package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
)

// EmailOutbox delivers notification emails reliably. Messages are written to
// the email_outbox table and sent by a background worker that retries with
// exponential backoff, so a slow or unavailable SMTP server never blocks a
// request and a restart loses nothing. Several API instances may run the
// worker: rows are claimed with FOR UPDATE SKIP LOCKED.
//
// Only notifications go through the outbox. Messages carrying a secret (an
// invite or password-reset link) are sent directly and never stored.
type EmailOutbox struct {
	db    *sql.DB
	email *EmailService
	now   func() time.Time
}

// Outbox delivery states.
const (
	OutboxPending = "pending"
	OutboxSent    = "sent"
	OutboxDead    = "dead" // gave up after outboxMaxAttempts
)

const (
	outboxMaxAttempts = 8
	outboxBatch       = 20
	outboxRetention   = 30 * 24 * time.Hour
)

// NewEmailOutbox creates the outbox.
func NewEmailOutbox(db *sql.DB, email *EmailService) *EmailOutbox {
	return &EmailOutbox{db: db, email: email, now: time.Now}
}

// Message is one queued email.
type Message struct {
	TenantID uuid.UUID // uuid.Nil: platform message, global SMTP server
	To       string
	Subject  string
	Text     string
	HTML     string // optional; built from Text when empty
	Kind     string // e.g. security.password_changed
}

// Enqueue stores a message for delivery. It returns an error only when the
// message could not be stored.
func (o *EmailOutbox) Enqueue(ctx context.Context, m Message) error {
	if o == nil {
		return errors.New("email outbox is not available")
	}
	m.To = strings.TrimSpace(m.To)
	if m.To == "" || !strings.Contains(m.To, "@") || strings.ContainsAny(m.To, "\r\n,;") {
		return fmt.Errorf("invalid recipient")
	}
	if m.HTML == "" {
		m.HTML = PlainToHTML(m.Text)
	}
	var tenant interface{}
	if m.TenantID != uuid.Nil {
		tenant = m.TenantID
	}
	_, err := o.db.ExecContext(ctx, `
		INSERT INTO email_outbox (tenant_id, recipient, subject, text_body, html_body, kind)
		VALUES ($1, $2, $3, $4, $5, $6)`, tenant, m.To, truncateRunes(m.Subject, 250), m.Text, m.HTML, m.Kind)
	return err
}

// Run delivers queued messages until ctx ends.
func (o *EmailOutbox) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 10 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	lastPurge := time.Time{}
	for {
		for {
			n, err := o.DeliverBatch(ctx)
			if err != nil {
				slog.ErrorContext(ctx, "email outbox delivery failed", "component", "email", "error", err)
			}
			if n < outboxBatch || ctx.Err() != nil {
				break
			}
		}
		if time.Since(lastPurge) > time.Hour {
			if _, err := o.db.ExecContext(ctx,
				`DELETE FROM email_outbox WHERE status IN ('sent', 'dead') AND created_at < $1`, o.now().Add(-outboxRetention)); err != nil {
				slog.WarnContext(ctx, "email outbox purge failed", "component", "email", "error", err)
			}
			lastPurge = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type outboxRow struct {
	id       uuid.UUID
	tenant   uuid.NullUUID
	to       string
	subject  string
	text     string
	html     string
	attempts int
}

// DeliverBatch sends up to outboxBatch due messages and returns how many it
// tried.
func (o *EmailOutbox) DeliverBatch(ctx context.Context) (int, error) {
	tx, err := o.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Messages of every tenant; app.bypass_rls is scoped to this transaction
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, tenant_id, recipient, subject, text_body, html_body, attempts
		FROM email_outbox
		WHERE status = 'pending' AND next_attempt_at <= NOW()
		ORDER BY next_attempt_at
		LIMIT $1
		FOR UPDATE SKIP LOCKED`, outboxBatch)
	if err != nil {
		return 0, err
	}
	var batch []outboxRow
	for rows.Next() {
		var r outboxRow
		if err := rows.Scan(&r.id, &r.tenant, &r.to, &r.subject, &r.text, &r.html, &r.attempts); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	for _, r := range batch {
		tenant := uuid.Nil
		if r.tenant.Valid {
			tenant = r.tenant.UUID
		}
		sendErr := o.email.SendMessage(tenant, r.to, r.subject, r.html, r.text)
		attempts := r.attempts + 1
		switch {
		case sendErr == nil:
			_, err = tx.ExecContext(ctx, `UPDATE email_outbox SET status = 'sent', attempts = $2, sent_at = NOW(), last_error = NULL WHERE id = $1`,
				r.id, attempts)
		case attempts >= outboxMaxAttempts:
			slog.ErrorContext(ctx, "email delivery abandoned", "component", "email", "outbox_id", r.id, "tenant_id", tenant, "attempts", attempts, "error", sendErr)
			_, err = tx.ExecContext(ctx, `UPDATE email_outbox SET status = 'dead', attempts = $2, last_error = $3 WHERE id = $1`,
				r.id, attempts, truncateRunes(sendErr.Error(), 1000))
		default:
			_, err = tx.ExecContext(ctx, `UPDATE email_outbox SET attempts = $2, last_error = $3, next_attempt_at = $4 WHERE id = $1`,
				r.id, attempts, truncateRunes(sendErr.Error(), 1000), o.now().Add(outboxBackoff(attempts)))
		}
		if err != nil {
			return len(batch), err
		}
	}
	return len(batch), tx.Commit()
}

// outboxBackoff is 30s, 1m, 2m, 4m ... capped at 1h.
func outboxBackoff(attempts int) time.Duration {
	d := 30 * time.Second
	for i := 1; i < attempts && d < time.Hour; i++ {
		d *= 2
	}
	if d > time.Hour {
		d = time.Hour
	}
	return d
}

// Delivery is an outbox entry as shown to administrators (no body).
type Delivery struct {
	ID        uuid.UUID  `json:"id"`
	Recipient string     `json:"recipient"`
	Subject   string     `json:"subject"`
	Kind      string     `json:"kind"`
	Status    string     `json:"status"`
	Attempts  int        `json:"attempts"`
	LastError *string    `json:"last_error,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	SentAt    *time.Time `json:"sent_at,omitempty"`
	NextTryAt *time.Time `json:"next_attempt_at,omitempty"`
}

// ListDeliveries returns a tenant's recent notification emails.
func (o *EmailOutbox) ListDeliveries(ctx context.Context, tenantID uuid.UUID, status string, limit int) ([]Delivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := o.db.QueryContext(ctx, `
		SELECT id, recipient, subject, COALESCE(kind, ''), status, attempts, last_error, created_at, sent_at,
		       CASE WHEN status = 'pending' THEN next_attempt_at END
		FROM email_outbox
		WHERE tenant_id = $1 AND ($2 = '' OR status = $2)
		ORDER BY created_at DESC LIMIT $3`, tenantID, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Delivery{}
	for rows.Next() {
		var d Delivery
		if err := rows.Scan(&d.ID, &d.Recipient, &d.Subject, &d.Kind, &d.Status, &d.Attempts, &d.LastError,
			&d.CreatedAt, &d.SentAt, &d.NextTryAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Retry puts a failed (dead) message of the tenant back in the queue.
func (o *EmailOutbox) Retry(ctx context.Context, tenantID, id uuid.UUID) error {
	res, err := o.db.ExecContext(ctx, `
		UPDATE email_outbox SET status = 'pending', attempts = 0, next_attempt_at = NOW()
		WHERE id = $1 AND tenant_id = $2 AND status = 'dead'`, id, tenantID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// PlainToHTML wraps plain text in a minimal, escaped HTML body.
func PlainToHTML(text string) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><body style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5;color:#1f2937;max-width:600px;margin:0 auto;padding:24px">`)
	for _, para := range strings.Split(strings.TrimSpace(text), "\n\n") {
		b.WriteString("<p>")
		b.WriteString(strings.ReplaceAll(html.EscapeString(para), "\n", "<br>"))
		b.WriteString("</p>")
	}
	b.WriteString(`<hr style="border:none;border-top:1px solid #e5e7eb;margin-top:24px"><p style="color:#6b7280;font-size:12px">`)
	b.WriteString(html.EscapeString(productName()))
	b.WriteString(` security notification. You cannot unsubscribe from security notices.</p></body></html>`)
	return b.String()
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
