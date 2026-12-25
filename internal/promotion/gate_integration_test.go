package promotion

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Features add checks to every stage, before and after a build is released.
func TestGatesOfFeatures(t *testing.T) {
	f := newFixture(t, StageInput{Name: "dev"}, StageInput{Name: "release", Upstream: []string{"dev"}})
	f.sign()
	answer := map[string]GateCheck{} // by stage
	var asked []GateInput
	var broken error
	f.e.Gates = []Gate{func(_ context.Context, in GateInput) ([]GateCheck, error) {
		if in.TenantID != f.tenant {
			return nil, nil
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		asked = append(asked, in)
		if c, ok := answer[in.Stage]; ok {
			return []GateCheck{c}, broken
		}
		return nil, broken
	}}
	check := func(status, detail, source string) GateCheck {
		return GateCheck{Check: Check{Name: "organization policy: p", Status: status, Detail: detail, Source: source}}
	}
	boss := Actor{UserID: f.dev, Admin: true}
	build, file := f.build("app", "1", "a.bin")
	last := func(p *Promotion) Check { return p.Checks[len(p.Checks)-1] }

	answer["dev"] = check(CheckRecorded, "would block", "v1")
	p, _, err := f.e.Request(f.ctx, f.tenant, boss, build, RequestInput{Stage: "dev"})
	f.must(err)
	if p.Status != StatusPromoted || last(p) != answer["dev"].Check {
		t.Fatalf("recorded only: %+v", p)
	}
	if in := asked[0]; in.Project != "app" || in.Lifecycle != "standard" || in.Stage != "dev" || in.Released || len(in.Artifacts) != 1 || in.Artifacts[0] != file {
		t.Fatalf("%+v", in)
	}
	pr, _ := f.proofOf(p.ID)
	for _, c := range pr.Checks {
		if c.Status == CheckRecorded {
			t.Fatal("the proof lists what was no condition")
		}
	}

	broken = errors.New("away")
	if _, _, err := f.e.Request(f.ctx, f.tenant, boss, build, RequestInput{Stage: "release"}); !errors.Is(err, broken) {
		t.Fatalf("no answer is no permission: %v", err)
	}
	broken = nil
	answer["release"] = check(CheckFail, "1 critical", "v1")
	p, _, err = f.e.Request(f.ctx, f.tenant, boss, build, RequestInput{Stage: "release"})
	f.must(err)
	if p.Status != StatusFailed || f.in("release") != "" {
		t.Fatalf("%+v", p)
	}
	p, _, err = f.e.Request(f.ctx, f.tenant, boss, build, RequestInput{Stage: "release", Override: true, Reason: "accepted"})
	f.must(err)
	if p.Status != StatusPromoted || last(p).Status != CheckOverridden {
		t.Fatalf("%+v", p)
	}

	// Released builds
	now := time.Now()
	f.e.Now = func() time.Time { return now }
	var told []string
	f.e.OnAtRisk = func(_ context.Context, tenant uuid.UUID, list []AtRisk) {
		for _, r := range list {
			if tenant == f.tenant {
				told = append(told, r.Stage+": "+r.Problems[0].Detail)
			}
		}
	}
	for _, c := range []struct {
		what  string
		check GateCheck
		want  int
	}{
		{"accepted, also in a new version of the policy", check(CheckFail, "1 critical", "v2"), 0},
		{"recorded", check(CheckRecorded, "2 critical", "v2"), 0},
		{"nobody can tell", GateCheck{Check: check(CheckFail, "no result", "v2").Check, Undecided: true}, 0},
		{"another finding", check(CheckFail, "2 critical", "v2"), 1},
		{"told once", check(CheckFail, "2 critical", "v2"), 0},
	} {
		told, asked = nil, nil
		answer["release"] = c.check
		now = now.Add(2 * time.Hour)
		f.must(f.e.Recheck(context.Background()))
		if len(told) != c.want {
			t.Errorf("%s: %v", c.what, told)
		}
		if len(asked) != 2 || !asked[0].Released {
			t.Errorf("%s: %+v", c.what, asked)
		}
	}
}
