package notify

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPreferenceWants(t *testing.T) {
	def := DefaultPreference(CategoryVulnerabilities)
	cases := []struct {
		name            string
		pref            Preference
		category, sev   string
		wantApp, wantEm bool
	}{
		{"vulnerability default skips medium", def, CategoryVulnerabilities, SeverityMedium, false, false},
		{"vulnerability default shows high", def, CategoryVulnerabilities, SeverityHigh, true, false},
		{"category off", Preference{InApp: false, Email: true, MinSeverity: SeverityInfo}, CategoryDownloads, SeverityCritical, false, false},
		{"e-mail opt-in", Preference{InApp: true, Email: true, MinSeverity: SeverityHigh}, CategoryExploited, SeverityCritical, true, true},
		{"e-mail below floor", Preference{InApp: true, Email: true, MinSeverity: SeverityCritical}, CategorySignatures, SeverityHigh, false, false},
		{"account always in app", Preference{InApp: false, Email: true, MinSeverity: SeverityCritical}, CategoryAccount, SeverityHigh, true, false},
		{"account e-mail at floor", Preference{InApp: false, Email: true, MinSeverity: SeverityHigh}, CategoryAccount, SeverityHigh, true, true},
	}
	for _, c := range cases {
		app, em := c.pref.Wants(c.category, c.sev)
		if app != c.wantApp || em != c.wantEm {
			t.Errorf("%s: got app=%v email=%v, want %v %v", c.name, app, em, c.wantApp, c.wantEm)
		}
	}
}

func TestPreferencesResolveAndValidate(t *testing.T) {
	p := Preferences{CategoryDownloads: {InApp: false, MinSeverity: "bogus"}}.Resolve()
	if len(p) != len(Categories) {
		t.Fatalf("resolved %d categories, want %d", len(p), len(Categories))
	}
	if p[CategoryDownloads].InApp || p[CategoryDownloads].MinSeverity != SeverityInfo {
		t.Errorf("downloads = %+v: the choice must be kept and a bad severity replaced", p[CategoryDownloads])
	}
	if p[CategoryVulnerabilities] != DefaultPreference(CategoryVulnerabilities) {
		t.Errorf("unset category should get the default")
	}
	if err := (Preferences{"nope": {MinSeverity: SeverityInfo}}).Validate(); err == nil {
		t.Error("unknown category accepted")
	}
	if err := (Preferences{CategoryAudit: {MinSeverity: "urgent"}}).Validate(); err == nil {
		t.Error("unknown severity accepted")
	}
}

func TestEventValidate(t *testing.T) {
	tid, uid := uuid.New(), uuid.New()
	bad := []Event{
		{Category: CategoryAudit, Severity: SeverityHigh, Title: "x"},
		{TenantID: tid, Category: "other", Severity: SeverityHigh, Title: "x"},
		{TenantID: tid, Category: CategoryAudit, Severity: "urgent", Title: "x"},
		{TenantID: tid, Category: CategoryAccount, Severity: SeverityHigh, Title: "x"},
		{TenantID: tid, Category: CategoryAudit, Severity: SeverityHigh, Title: "  "},
	}
	for i, ev := range bad {
		if err := ev.validate(); err == nil {
			t.Errorf("event %d accepted", i)
		}
	}
	ev := Event{TenantID: tid, Category: CategoryAccount, Severity: SeverityHigh, UserID: &uid,
		Title: strings.Repeat("é", 400), Message: strings.Repeat("a", 5000)}
	if err := ev.validate(); err != nil {
		t.Fatal(err)
	}
	if len(ev.Title) > maxTitle || len(ev.Message) > maxMessage || !strings.HasPrefix(ev.Title, "é") {
		t.Errorf("text not trimmed to valid UTF-8 within limits: %d %d", len(ev.Title), len(ev.Message))
	}
}

type fakeStore struct {
	mu         sync.Mutex
	recipients []Recipient
	seen       map[string]bool // user|dedupe
	inserted   []uuid.UUID
	err        error
}

func (f *fakeStore) Recipients(context.Context, Event) ([]Recipient, error) {
	return f.recipients, f.err
}

func (f *fakeStore) Insert(_ context.Context, ev Event, users []uuid.UUID) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	var out []uuid.UUID
	for _, u := range users {
		k := u.String() + "|" + ev.DedupeKey
		if ev.DedupeKey != "" && f.seen[k] {
			continue
		}
		f.seen[k] = true
		out = append(out, u)
	}
	f.inserted = append(f.inserted, out...)
	return out, f.err
}

func TestDeliverFansOutByPreferenceAndDedupes(t *testing.T) {
	tid := uuid.New()
	wantsMail, quiet, off := uuid.New(), uuid.New(), uuid.New()
	store := &fakeStore{recipients: []Recipient{
		{UserID: wantsMail, Email: "a@example.test", Prefs: Preferences{CategoryExploited: {InApp: true, Email: true, MinSeverity: SeverityHigh}}},
		{UserID: quiet, Email: "b@example.test"},
		{UserID: off, Email: "c@example.test", Prefs: Preferences{CategoryExploited: {InApp: false, MinSeverity: SeverityInfo}}},
	}}
	svc := NewService(store, 4)
	var mails []string
	svc.SetMailer(func(_ context.Context, gotTenant uuid.UUID, to, subject, _, kind string) error {
		if gotTenant != tid || kind != "notification.exploited" || !strings.Contains(subject, "URGENT") {
			t.Errorf("mail tenant=%v kind=%q subject=%q", gotTenant, kind, subject)
		}
		mails = append(mails, to)
		return nil
	}, "https://securestor.example.test")
	broadcasts := 0
	svc.SetBroadcaster(func(got uuid.UUID) {
		if got != tid {
			t.Errorf("broadcast to %v", got)
		}
		broadcasts++
	})
	ev := Event{TenantID: tid, Category: CategoryExploited, Severity: SeverityCritical, Title: "CVE-1 in app 1.0", DedupeKey: "kev:a:CVE-1"}

	if err := svc.Deliver(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 2 || len(mails) != 1 || mails[0] != "a@example.test" || broadcasts != 1 {
		t.Fatalf("inserted=%v mails=%v broadcasts=%d", store.inserted, mails, broadcasts)
	}
	// The same event again: nobody gets a second row, an e-mail or a refresh.
	if err := svc.Deliver(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 2 || len(mails) != 1 || broadcasts != 1 {
		t.Errorf("repeat delivered again: inserted=%d mails=%d broadcasts=%d", len(store.inserted), len(mails), broadcasts)
	}
}

func TestDeliverReportsStoreError(t *testing.T) {
	svc := NewService(&fakeStore{err: errors.New("db down")}, 1)
	err := svc.Deliver(context.Background(), Event{TenantID: uuid.New(), Category: CategoryAudit, Severity: SeverityCritical, Title: "x"})
	if err == nil {
		t.Fatal("want error")
	}
}

func TestPublishNeverBlocksAndRunDrains(t *testing.T) {
	store := &fakeStore{recipients: []Recipient{{UserID: uuid.New()}}}
	svc := NewService(store, 2)
	ev := Event{TenantID: uuid.New(), Category: CategoryAudit, Severity: SeverityCritical, Title: "x"}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5; i++ {
			svc.Publish(ev)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Publish blocked on a full queue")
	}
	if svc.Dropped() != 3 {
		t.Errorf("dropped %d, want 3", svc.Dropped())
	}
	svc.Publish(Event{}) // invalid: dropped without counting against the queue
	ctx, cancel := context.WithCancel(context.Background())
	go svc.Run(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for {
		store.mu.Lock()
		n := len(store.inserted)
		store.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Run delivered %d of 2 queued events", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()

	var nilSvc *Service
	nilSvc.Publish(ev) // a nil service is a no-op
}

func TestCursorRoundTrip(t *testing.T) {
	n := Notification{ID: uuid.New(), CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 123, time.UTC)}
	c, err := decodeCursor(encodeCursor(n))
	if err != nil || c.ID != n.ID || !c.At.Equal(n.CreatedAt) {
		t.Fatalf("round trip: %+v %v", c, err)
	}
	if _, err := decodeCursor("not-base64!"); err == nil {
		t.Error("bad cursor accepted")
	}
	if c, err := decodeCursor(""); c != nil || err != nil {
		t.Error("empty cursor should mean the first page")
	}
}

func TestRemindIgnoresSettingsAndNeedsOneWay(t *testing.T) {
	user := uuid.New()
	ev := Event{TenantID: uuid.New(), Category: CategoryExploited, Severity: SeverityCritical, Title: "Due in 4 hours", UserID: &user}
	store := &fakeStore{recipients: []Recipient{{UserID: user, Prefs: Preferences{CategoryExploited: {InApp: false, MinSeverity: SeverityCritical}}}}}
	var to, text string
	var mailErr error
	s := NewService(store, 1)
	s.SetMailer(func(_ context.Context, _ uuid.UUID, address, _, body, _ string) error {
		to, text = address, body
		return mailErr
	}, "https://store.example")

	if err := s.Remind(context.Background(), ev, "a@example.com", "Please look."); err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 1 || to != "a@example.com" || !strings.Contains(text, "Please look.") || !strings.Contains(text, "https://store.example") {
		t.Fatalf("inbox %d, e-mail to %q: %q", len(store.inserted), to, text)
	}
	mailErr = errors.New("queue full")
	if err := s.Remind(context.Background(), ev, "a@example.com", "x"); err != nil {
		t.Errorf("told in the app, so no error: %v", err)
	}
	store.err = errors.New("database down")
	if err := s.Remind(context.Background(), ev, "a@example.com", "x"); err == nil {
		t.Error("told neither way, but no error")
	}
	ev.UserID = nil
	if err := s.Remind(context.Background(), ev, "a@example.com", "x"); err == nil {
		t.Error("a reminder without a user was accepted")
	}
}
