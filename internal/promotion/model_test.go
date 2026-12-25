package promotion

import (
	"errors"
	"strings"
	"testing"
)

func firmware() LifecycleInput {
	return LifecycleInput{Name: "Firmware", Stages: []StageInput{
		{Name: "nightly", AutoPromote: true},
		{Name: "dev", Upstream: []string{"nightly"}, AutoPromote: true, MinSoakSeconds: 3600},
		{Name: "qa-eu", Upstream: []string{"dev"}},
		{Name: "qa-us", Upstream: []string{"dev"}},
		{Name: "rc", Upstream: []string{"qa-eu", "qa-us"}, Approvals: 1},
		{Name: "release", Upstream: []string{"rc"}, Approvals: 2, Requirements: []string{"SBOM", "signature", "build"}},
	}}
}

func TestNormalizeLifecycle(t *testing.T) {
	in, err := firmware().Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if in.Name != "firmware" || in.Stages[4].UpstreamMode != "all" || !*in.Stages[0].SeparateDuties {
		t.Errorf("defaults: %+v", in)
	}
	if got := strings.Join(in.Stages[5].Requirements, ","); got != "ci,sbom,signature" {
		t.Errorf("requirements = %s", got)
	}
	for name, mutate := range map[string]func(*LifecycleInput){
		"no stages":        func(l *LifecycleInput) { l.Stages = nil },
		"bad name":         func(l *LifecycleInput) { l.Name = "Fïrmware!" },
		"duplicate stage":  func(l *LifecycleInput) { l.Stages[1].Name = "nightly" },
		"unknown upstream": func(l *LifecycleInput) { l.Stages[1].Upstream = []string{"staging"} },
		"self upstream":    func(l *LifecycleInput) { l.Stages[1].Upstream = []string{"dev"} },
		"cycle":            func(l *LifecycleInput) { l.Stages[0].Upstream = []string{"release"} },
		"mode":             func(l *LifecycleInput) { l.Stages[4].UpstreamMode = "some" },
		"requirement":      func(l *LifecycleInput) { l.Stages[5].Requirements = []string{"tests"} },
		"approvals":        func(l *LifecycleInput) { l.Stages[5].Approvals = 9 },
		"soak":             func(l *LifecycleInput) { l.Stages[1].MinSoakSeconds = -1 },
	} {
		in := firmware()
		mutate(&in)
		if _, err := in.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDownstream(t *testing.T) {
	in, _ := firmware().Normalize()
	l := Lifecycle{}
	for _, s := range in.Stages {
		l.Stages = append(l.Stages, Stage{Name: s.Name, Upstream: s.Upstream})
	}
	names := func(ss []Stage) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.Name)
		}
		return strings.Join(out, ",")
	}
	if got := names(l.Downstream("qa-eu")); got != "qa-eu,rc,release" {
		t.Errorf("after qa-eu: %s", got)
	}
	if got := names(l.Downstream("nightly")); got != "nightly,dev,qa-eu,qa-us,rc,release" {
		t.Errorf("after nightly: %s", got)
	}
	if got := names(l.Downstream("release")); got != "release" {
		t.Errorf("after release: %s", got)
	}
}

func TestOutcome(t *testing.T) {
	c := func(name, status string) Check { return Check{Name: name, Status: status} }
	for _, tc := range []struct {
		checks  []Check
		status  string
		waiting string
	}{
		{[]Check{c("build", CheckPass), c("policy: fw 1", CheckWarn)}, StatusPromoted, ""},
		{[]Check{c("build", CheckPending), c("soak", CheckPending), c("approvals", CheckPending), c("policy: a 1", CheckPending), c("policy: b 1", CheckPending)},
			StatusPending, "build,soak,approvals,checks"},
		{[]Check{c("soak", CheckPending), c("upstream", CheckFail)}, StatusFailed, ""},
		{[]Check{c("upstream", CheckOverridden), c("approvals", CheckPending)}, StatusPending, "approvals"},
	} {
		status, waiting := Outcome(tc.checks)
		if status != tc.status || strings.Join(waiting, ",") != tc.waiting {
			t.Errorf("%v: %s %v", tc.checks, status, waiting)
		}
	}
}

func TestRequestInput(t *testing.T) {
	if _, err := (RequestInput{Stage: "qa", Override: true}).Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("override without reason: %v", err)
	}
	if in, err := (RequestInput{Stage: " QA "}).Validate(); err != nil || in.Stage != "qa" {
		t.Errorf("stage: %v %v", in, err)
	}
}

func TestDeviceUpdateStages(t *testing.T) {
	in := func(stages ...StageInput) LifecycleInput { return LifecycleInput{Name: "fw", Stages: stages} }
	for name, bad := range map[string]LifecycleInput{
		"two stages, one channel": in(StageInput{Name: "a", OTAChannel: "beta"}, StageInput{Name: "b", OTAChannel: "beta"}),
		"channel name":            in(StageInput{Name: "a", OTAChannel: "no spaces"}),
		"percentage":              in(StageInput{Name: "a", OTAChannel: "beta", OTAStartPercentage: 101}),
	} {
		if _, err := bad.Normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	out, err := in(StageInput{Name: "a", OTAStartPercentage: 50}).Normalize()
	if err != nil || out.Stages[0].OTAStartPercentage != 0 {
		t.Fatalf("no channel, no start: %+v %v", out, err)
	}
	now := &Lifecycle{Stages: []Stage{{Name: "a", OTAChannel: "beta", OTAStartPercentage: 5}, {Name: "b"}}}
	for name, c := range map[string]struct {
		in   LifecycleInput
		l    *Lifecycle
		want bool
	}{
		"unchanged":     {in(StageInput{Name: "A", OTAChannel: "beta", OTAStartPercentage: 5}, StageInput{Name: "b"}), now, false},
		"disconnected":  {in(StageInput{Name: "a"}), now, false},
		"more devices":  {in(StageInput{Name: "a", OTAChannel: "beta", OTAStartPercentage: 100}), now, true},
		"another stage": {in(StageInput{Name: "b", OTAChannel: "beta", OTAStartPercentage: 5}), now, true},
		"new":           {in(StageInput{Name: "a", OTAChannel: "beta"}), nil, true},
		"new, none":     {in(StageInput{Name: "a", ProductRelease: true}), nil, false},
	} {
		if got := c.in.StartsRollouts(c.l); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
