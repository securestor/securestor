package api

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/promotion"
)

// One new vulnerability can put many builds at risk: everybody gets one message.
func TestAtRiskEvents(t *testing.T) {
	risk := func(name, stage string, id uuid.UUID) promotion.AtRisk {
		return promotion.AtRisk{Build: promotion.BuildRef{ID: id, Name: name, Number: "1"}, Stage: stage,
			Problems: []promotion.Check{{Name: "policy", Detail: "vulnerabilities: 1 critical"}}}
	}
	pay, web, loose := uuid.New(), uuid.New(), uuid.New()
	ann, bob := uuid.New(), uuid.New()
	list := []promotion.AtRisk{risk("web", "qa", web), risk("payments", "release", pay), risk("payments", "qa", pay), risk("loose", "qa", loose)}
	owners := func(r promotion.AtRisk) []uuid.UUID {
		return map[string][]uuid.UUID{"payments": {ann, bob}, "web": {ann}}[r.Build.Name]
	}
	got := map[uuid.UUID]notify.Event{}
	events := atRiskEvents(uuid.New(), list, owners, time.Now())
	for _, ev := range events {
		u := uuid.Nil
		if ev.UserID != nil {
			u = *ev.UserID
		}
		got[u] = ev
	}
	if len(events) != 3 || len(got) != 3 {
		t.Fatalf("one each: %+v", events)
	}
	if ev := got[ann]; ev.Title != "2 builds no longer pass the policy of their stage" || strings.Count(ev.Message, "\n") != 3 {
		t.Fatalf("%q %q", ev.Title, ev.Message)
	}
	if ev := got[bob]; ev.Title != "payments #1 no longer passes the policy of release" || strings.Contains(ev.Message, "web") || !strings.Contains(ev.Message, "1 critical") {
		t.Fatalf("%q %q", ev.Title, ev.Message)
	}
	if ev := got[uuid.Nil]; !strings.Contains(ev.Title, "loose") || ev.Category != notify.CategoryReleases {
		t.Fatalf("nobody owns it: the release managers hear: %+v", ev)
	}
	many := make([]promotion.AtRisk, 100)
	for i := range many {
		many[i] = risk("p", "qa", uuid.New())
	}
	if ev := atRiskEvents(uuid.New(), many, owners, time.Now())[0]; strings.Count(ev.Message, "\n") != 21 || !strings.HasSuffix(ev.Message, "…") {
		t.Fatalf("a long list is cut: %d lines", strings.Count(ev.Message, "\n"))
	}
}
