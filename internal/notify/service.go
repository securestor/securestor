package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Retention is how long a notification is kept.
const Retention = 90 * 24 * time.Hour

// Mailer queues an e-mail; the outbox delivers it.
type Mailer func(ctx context.Context, tenantID uuid.UUID, to, subject, text, kind string) error

// Broadcaster tells a tenant's open browsers that inboxes changed. It carries
// no content: each browser asks for its own user's count.
type Broadcaster func(tenantID uuid.UUID)

type storeAPI interface {
	Recipients(ctx context.Context, ev Event) ([]Recipient, error)
	Insert(ctx context.Context, ev Event, users []uuid.UUID) ([]uuid.UUID, error)
}

// Service publishes events. Publish never blocks the caller: events go to a
// bounded queue drained by Run. A nil *Service is valid and does nothing, so
// event sources need no checks.
type Service struct {
	store     storeAPI
	mail      Mailer
	broadcast Broadcaster
	baseURL   string
	queue     chan Event
	dropped   atomic.Int64
	timeout   time.Duration
}

// NewService creates a service with room for queueSize pending events.
func NewService(store storeAPI, queueSize int) *Service {
	if queueSize <= 0 {
		queueSize = 1024
	}
	return &Service{store: store, queue: make(chan Event, queueSize), timeout: 15 * time.Second}
}

// SetMailer connects e-mail delivery; baseURL is linked from the message.
func (s *Service) SetMailer(m Mailer, baseURL string) {
	if s != nil {
		s.mail, s.baseURL = m, strings.TrimRight(baseURL, "/")
	}
}

// SetBroadcaster connects the realtime channel.
func (s *Service) SetBroadcaster(b Broadcaster) {
	if s != nil {
		s.broadcast = b
	}
}

// Dropped returns how many events were dropped because the queue was full.
func (s *Service) Dropped() int64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

// Publish queues an event for delivery. An invalid event is logged and
// dropped; so is any event that arrives while the queue is full.
func (s *Service) Publish(ev Event) {
	if s == nil {
		return
	}
	if err := ev.validate(); err != nil {
		slog.Warn("notification dropped", "component", "notify", "error", err)
		return
	}
	select {
	case s.queue <- ev:
	default:
		s.dropped.Add(1)
		slog.Warn("notification queue full, event dropped", "component", "notify",
			"tenant_id", ev.TenantID, "category", ev.Category)
	}
}

// Run delivers queued events until ctx ends. Run it on every replica: each
// drains its own queue.
func (s *Service) Run(ctx context.Context) {
	if s == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.queue:
			dctx, cancel := context.WithTimeout(ctx, s.timeout)
			if err := s.Deliver(dctx, ev); err != nil {
				slog.ErrorContext(ctx, "notification delivery failed", "component", "notify",
					"tenant_id", ev.TenantID, "category", ev.Category, "error", err)
			}
			cancel()
		}
	}
}

// Deliver stores the event for its recipients now, e-mails those who asked
// for it and tells the tenant's browsers. It returns how it went; it does not
// queue.
func (s *Service) Deliver(ctx context.Context, ev Event) error {
	if err := ev.validate(); err != nil {
		return err
	}
	ctx = database.WithTenantScope(ctx, ev.TenantID)
	recipients, err := s.store.Recipients(ctx, ev)
	if err != nil {
		return err
	}
	inApp, email := Select(recipients, ev)
	added, err := s.store.Insert(ctx, ev, inApp)
	if err != nil {
		return err
	}
	if len(added) > 0 && s.broadcast != nil {
		s.broadcast(ev.TenantID)
	}
	// Only people who got it now (not a repeat by dedupe key) are e-mailed.
	fresh := make(map[uuid.UUID]bool, len(added))
	for _, u := range added {
		fresh[u] = true
	}
	if s.mail == nil {
		return nil
	}
	for _, r := range email {
		if !fresh[r.UserID] {
			continue // already told about this event
		}
		if err := s.mail(ctx, ev.TenantID, r.Email, emailSubject(ev), s.emailText(ev), "notification."+ev.Category); err != nil {
			slog.WarnContext(ctx, "notification e-mail not queued", "component", "notify",
				"tenant_id", ev.TenantID, "user_id", r.UserID, "error", err)
		}
	}
	return nil
}

// Remind tells ev.UserID about a duty with a deadline now, in the app and by
// e-mail to the given address, whatever the user's settings say: a legal
// deadline must not pass because a category was switched off. text is the
// e-mail's; it can say less than the event, since e-mail is not confidential.
// The error says that the user was told neither way. The caller makes sure that
// it does not remind twice.
func (s *Service) Remind(ctx context.Context, ev Event, email, text string) error {
	if s == nil {
		return errors.New("notify: not available")
	}
	if err := ev.validate(); err != nil {
		return err
	}
	if ev.UserID == nil {
		return errors.New("notify: a reminder needs its user")
	}
	ctx = database.WithTenantScope(ctx, ev.TenantID)
	added, inAppErr := s.store.Insert(ctx, ev, []uuid.UUID{*ev.UserID})
	if len(added) > 0 && s.broadcast != nil {
		s.broadcast(ev.TenantID)
	}
	emailErr := errors.New("no e-mail address")
	if s.mail != nil && strings.TrimSpace(email) != "" {
		if s.baseURL != "" {
			text += "\n\nOpen SecureStor: " + s.baseURL
		}
		emailErr = s.mail(ctx, ev.TenantID, email, emailSubject(ev), text+"\n", "reminder."+ev.Category)
	}
	if inAppErr != nil && emailErr != nil {
		return fmt.Errorf("notify: reminder not delivered: %w", errors.Join(inAppErr, emailErr))
	}
	if inAppErr != nil {
		slog.WarnContext(ctx, "reminder only sent by e-mail", "component", "notify", "tenant_id", ev.TenantID, "user_id", *ev.UserID, "error", inAppErr)
	}
	return nil
}

// Select splits recipients by what their preferences ask for: the users who
// get the event in the app, and those who also get an e-mail.
func Select(recipients []Recipient, ev Event) (inApp []uuid.UUID, email []Recipient) {
	for _, r := range recipients {
		pref := r.Prefs.Resolve()[ev.Category]
		app, mail := pref.Wants(ev.Category, ev.Severity)
		if app {
			inApp = append(inApp, r.UserID)
		}
		if mail && strings.TrimSpace(r.Email) != "" {
			email = append(email, r)
		}
	}
	return inApp, email
}

func emailSubject(ev Event) string {
	prefix := "[SecureStor] "
	if ev.Severity == SeverityCritical {
		prefix += "URGENT: "
	}
	return prefix + ev.Title
}

func (s *Service) emailText(ev Event) string {
	var b strings.Builder
	b.WriteString(ev.Title + "\n\n")
	if ev.Message != "" {
		b.WriteString(ev.Message + "\n\n")
	}
	fmt.Fprintf(&b, "Severity: %s\nTime: %s\n", ev.Severity, time.Now().UTC().Format("2006-01-02 15:04 UTC"))
	if s.baseURL != "" {
		fmt.Fprintf(&b, "Open SecureStor: %s\n", s.baseURL)
	}
	b.WriteString("\nYou receive this e-mail because of your notification settings in SecureStor (Notifications > Settings).\n")
	return b.String()
}

// Purger deletes old notifications.
type Purger interface {
	Purge(ctx context.Context, before time.Time, batch int) (int64, error)
}

// RunRetention deletes notifications older than Retention every interval.
// Run it on one replica.
func RunRetention(ctx context.Context, p Purger, interval time.Duration) {
	ctx = database.WithSystemScope(ctx)
	for {
		n, err := p.Purge(ctx, time.Now().Add(-Retention), 5000)
		if err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "notification retention failed", "component", "notify", "error", err)
		} else if n > 0 {
			slog.InfoContext(ctx, "old notifications deleted", "component", "notify", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
