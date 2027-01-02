package products

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/notify"
)

// supportSteps are the days before the end of support on which people are told,
// latest last.
var supportSteps = []int{90, 30, 7, 0}

const (
	// supportLate is for how many days the last message is made up for, if
	// nothing ran on the day itself.
	supportLate = 7
	// maxNamed is how many versions a message names.
	maxNamed = 10
)

// SupportMessages tells people before the support of a released version ends.
// The messages that were sent are in the database, so that each is sent once,
// also if somebody deletes the notification.
type SupportMessages struct {
	DB *sql.DB
	// Deliver is notify.Service.Deliver.
	Deliver func(ctx context.Context, ev notify.Event) error
	Now     func() time.Time // nil: time.Now
}

// Run checks every hour until ctx ends.
func (s *SupportMessages) Run(ctx context.Context) {
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := s.Check(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "messages about the end of support failed, will try again", "component", "products", "error", err)
		}
		timer.Reset(time.Hour)
	}
}

// ending is one message: the versions of a product whose support ends on the
// same day.
type ending struct {
	tenant   uuid.UUID
	product  uuid.UUID
	name     string
	until    time.Time
	left     int // days
	step     int // the one of supportSteps that is due
	releases []endingRelease
}

type endingRelease struct {
	id      uuid.UUID
	version string
}

func day(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

// supportStep says which step is due so many days before the end. Steps that
// were missed are left out: one message is enough.
func supportStep(left int) (step int, due bool) {
	if left < -supportLate {
		return 0, false
	}
	for _, s := range supportSteps {
		if left <= s {
			step, due = s, true
		}
	}
	return step, due
}

// Check sends every message that is due. A problem with one does not hold up
// the others.
func (s *SupportMessages) Check(ctx context.Context) error {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ctx = database.WithSystemScope(ctx)
	due, err := s.due(ctx, day(now().UTC()))
	if err != nil {
		return err
	}
	var problems []error
	for _, e := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := s.send(ctx, e); err != nil {
			problems = append(problems, fmt.Errorf("product %s: %w", e.product, err))
		}
	}
	return errors.Join(problems...)
}

func (s *SupportMessages) due(ctx context.Context, today time.Time) ([]*ending, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT r.tenant_id, r.product_id, p.name, r.release_id, r.version, r.support_until,
			(SELECT min(m.days) FROM support_end_messages m WHERE m.release_id = r.release_id AND m.support_until = r.support_until)
		FROM product_releases r
		JOIN products p ON p.product_id = r.product_id
		JOIN tenants t ON t.tenant_id = r.tenant_id
		WHERE r.status = 'released' AND t.status = 'active' AND r.support_until BETWEEN $1::date AND $2::date
		ORDER BY r.tenant_id, r.support_until, p.name, r.product_id, r.version`,
		today.AddDate(0, 0, -supportLate).Format(time.DateOnly), today.AddDate(0, 0, supportSteps[0]).Format(time.DateOnly))
	if err != nil {
		return nil, fmt.Errorf("list the releases whose support ends: %w", err)
	}
	defer rows.Close()
	var out []*ending
	for rows.Next() {
		var e ending
		var r endingRelease
		var sent sql.NullInt64 // the latest step
		if err := rows.Scan(&e.tenant, &e.product, &e.name, &r.id, &r.version, &e.until, &sent); err != nil {
			return nil, err
		}
		e.until = day(e.until)
		e.left = int(e.until.Sub(today).Hours() / 24)
		var ok bool
		if e.step, ok = supportStep(e.left); !ok || sent.Valid && sent.Int64 <= int64(e.step) {
			continue
		}
		if n := len(out); n > 0 && out[n-1].product == e.product && out[n-1].until.Equal(e.until) {
			out[n-1].releases = append(out[n-1].releases, r)
			continue
		}
		e.releases = []endingRelease{r}
		out = append(out, &e)
	}
	return out, rows.Err()
}

// send writes down that the message is sent and delivers it. If it cannot be
// delivered, nothing is written down, and the next check tries again.
func (s *SupportMessages) send(ctx context.Context, e *ending) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var claimed []endingRelease
	for _, r := range e.releases {
		res, err := tx.ExecContext(ctx, `INSERT INTO support_end_messages (release_id, support_until, days, tenant_id)
			VALUES ($1, $2::date, $3, $4) ON CONFLICT DO NOTHING`, r.id, e.until.Format(time.DateOnly), e.step, e.tenant)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n > 0 {
			claimed = append(claimed, r)
		}
	}
	if len(claimed) == 0 {
		return nil // another server was faster
	}
	e.releases = claimed
	if err := s.Deliver(ctx, e.event()); err != nil {
		return err
	}
	return tx.Commit()
}

func (e *ending) event() notify.Event {
	ev := notify.Event{
		TenantID: e.tenant, Category: notify.CategorySupport, Link: "tab:products",
		ResourceType: "product", ResourceID: e.product.String(),
		// If the server stops before the message is written down as sent
		DedupeKey: fmt.Sprintf("support-end:%s:%s:%d", e.releases[0].id, e.until.Format(time.DateOnly), e.step),
	}
	switch {
	case e.step <= 7:
		ev.Severity = notify.SeverityMedium
	case e.step <= 30:
		ev.Severity = notify.SeverityLow
	default:
		ev.Severity = notify.SeverityInfo
	}

	many := len(e.releases) > 1
	what, versions := e.name+" "+e.releases[0].version, "this version"
	if many {
		what, versions = fmt.Sprintf("%d versions of %s", len(e.releases), e.name), "these versions"
	}
	switch {
	case e.left < 0:
		ev.Title = fmt.Sprintf("Support for %s has ended", what)
	case e.left == 0:
		ev.Title = fmt.Sprintf("Support for %s ends today", what)
	case e.left == 1:
		ev.Title = fmt.Sprintf("Support for %s ends tomorrow", what)
	default:
		ev.Title = fmt.Sprintf("Support for %s ends in %d days", what, e.left)
	}

	var b strings.Builder
	if many {
		names := make([]string, 0, maxNamed)
		for _, r := range e.releases[:min(len(e.releases), maxNamed)] {
			names = append(names, r.version)
		}
		fmt.Fprintf(&b, "Versions: %s", strings.Join(names, ", "))
		if more := len(e.releases) - maxNamed; more > 0 {
			fmt.Fprintf(&b, " and %d more", more)
		}
		b.WriteString(". ")
	}
	date := e.until.Format("2 January 2006")
	if e.left < 0 {
		fmt.Fprintf(&b, "The last day of support was %s. Make sure your users know that there are no more security updates for %s.", date, versions)
	} else {
		fmt.Fprintf(&b, "The last day of support is %s. Tell your users in time that there will be no security updates for %s after that, or enter a later date if support goes on.", date, versions)
	}
	ev.Message = b.String()
	return ev
}
