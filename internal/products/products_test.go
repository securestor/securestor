package products

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestProductInputDefaultsAndValidation(t *testing.T) {
	in := ProductInput{Name: "  Gateway  "}
	if err := in.Normalize(); err != nil {
		t.Fatal(err)
	}
	if in.Name != "Gateway" || in.Category != CategoryDefault || in.SupportPeriodMonths != MinSupportMonths {
		t.Fatalf("defaults: %+v", in)
	}

	bad := []ProductInput{
		{},
		{Name: "x", Category: "class_iii"},
		{Name: "x", SupportPeriodMonths: 24},    // short without justification
		{Name: "x", SupportPeriodMonths: 700},   // too long
		{Name: "x", SecurityContact: "call us"}, // not an address
		{Name: "x", SecurityContact: "ftp://example.com/security"}, // wrong scheme
	}
	for i, in := range bad {
		if err := in.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: want ErrInvalid, got %v", i, err)
		}
	}

	ok := []ProductInput{
		{Name: "x", SupportPeriodMonths: 24, SupportJustification: "Event badge, used for one season"},
		{Name: "x", SecurityContact: "psirt@example.com"},
		{Name: "x", SecurityContact: "https://example.com/.well-known/security.txt"},
		{Name: "x", Category: CategoryImportantII},
	}
	for i, in := range ok {
		if err := in.Normalize(); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestMemberStates(t *testing.T) {
	in := ProductInput{Name: "Gateway", MemberStates: []string{"dk", " DE ", "DK"}}
	if err := in.Normalize(); err != nil || strings.Join(in.MemberStates, " ") != "DE DK" {
		t.Errorf("%v, %v", in.MemberStates, err)
	}
	in.MemberStates = []string{"UK"}
	if err := in.Normalize(); !errors.Is(err, ErrInvalid) {
		t.Errorf("not a Member State: %v", err)
	}
	if len(MemberStates) != 27 {
		t.Errorf("%d Member States", len(MemberStates))
	}
}

func TestConformityRoute(t *testing.T) {
	for _, c := range []string{CategoryDefault, CategoryImportantI, CategoryImportantII, CategoryCritical} {
		if ConformityRoute(c) == "" {
			t.Errorf("no route for %s", c)
		}
	}
	if ConformityRoute("nope") != "" {
		t.Error("unknown category has a route")
	}
}

func TestReleaseValidateFillsSupportUntil(t *testing.T) {
	p := &Product{SupportPeriodMonths: 60}
	r, err := (&ReleaseInput{Version: "2.0.0", ReleasedAt: "2026-03-01"}).validate(p)
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != ReleaseReleased || r.SupportUntil == nil || r.SupportUntil.Format(dateLayout) != "2031-03-01" {
		t.Fatalf("got %+v", r)
	}

	// Released without a date: today
	r, err = (&ReleaseInput{Version: "2.0.1"}).validate(p)
	if err != nil || r.ReleasedAt == nil {
		t.Fatalf("released_at not defaulted: %+v %v", r, err)
	}

	// Planned: no dates needed, none invented
	r, err = (&ReleaseInput{Version: "3.0", Status: ReleasePlanned}).validate(p)
	if err != nil || r.ReleasedAt != nil || r.SupportUntil != nil {
		t.Fatalf("planned: %+v %v", r, err)
	}

	// Explicit support_until is kept; RFC 3339 accepted
	r, err = (&ReleaseInput{Version: "1", ReleasedAt: "2026-01-01T10:00:00Z", SupportUntil: "2027-01-01"}).validate(p)
	if err != nil || r.SupportUntil.Format(dateLayout) != "2027-01-01" || r.ReleasedAt.Format(dateLayout) != "2026-01-01" {
		t.Fatalf("explicit: %+v %v", r, err)
	}
}

func TestReleaseValidateRejects(t *testing.T) {
	p := &Product{SupportPeriodMonths: 60}
	for i, in := range []ReleaseInput{
		{},
		{Version: "1", Status: "shipped"},
		{Version: "1", ReleasedAt: "01/02/2026"},
		{Version: "1", ReleasedAt: "2026-02-01", SupportUntil: "2026-01-01"},
		{Version: "1", ArtifactIDs: make([]uuid.UUID, maxArtifacts+1)},
	} {
		if _, err := in.validate(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: want ErrInvalid, got %v", i, err)
		}
	}
}

func TestSupportStatus(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	day := func(s string) *time.Time { t, _ := time.Parse(dateLayout, s); return &t }
	if SupportStatus(nil, now) != SupportActive {
		t.Error("nil end date")
	}
	if SupportStatus(day("2026-12-17"), now) != SupportActive {
		t.Error("the last day of support is still supported")
	}
	if SupportStatus(day("2026-12-16"), now) != SupportEnded {
		t.Error("yesterday's end date")
	}
}

func TestUniqueIDs(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	got := uniqueIDs([]uuid.UUID{a, uuid.Nil, b, a})
	if len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("got %v", got)
	}
}
