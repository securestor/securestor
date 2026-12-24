package licenses

import (
	"reflect"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"mit":                         "MIT",
		"Apache License, Version 2.0": "Apache-2.0",
		"apache-2.0":                  "Apache-2.0",
		"GPL-2.0+":                    "GPL-2.0-or-later",
		"  BSD  ":                     "BSD-3-Clause",
		"Some Custom License":         "Some Custom License",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		expr string
		cat  string
		ids  []string
	}{
		{"MIT", Permissive, []string{"MIT"}},
		{"GPL-3.0-only", StrongCopyleft, []string{"GPL-3.0-only"}},
		{"MIT OR GPL-3.0-only", Permissive, []string{"MIT", "GPL-3.0-only"}},
		{"MIT AND GPL-3.0-only", StrongCopyleft, []string{"MIT", "GPL-3.0-only"}},
		{"(MIT OR Apache-2.0) AND LGPL-2.1-only", WeakCopyleft, []string{"MIT", "Apache-2.0", "LGPL-2.1-only"}},
		{"GPL-2.0-only WITH Classpath-exception-2.0", StrongCopyleft, []string{"GPL-2.0-only"}},
		{"GPL-2.0+", StrongCopyleft, []string{"GPL-2.0-or-later"}},
		{"Apache License 2.0", Permissive, []string{"Apache-2.0"}},
		{"AGPL-3.0-or-later", NetworkCopyleft, []string{"AGPL-3.0-or-later"}},
		{"Acme Corp EULA", Unknown, []string{"Acme Corp EULA"}},
		{"", Unknown, nil},
	}
	for _, c := range cases {
		r := Classify(c.expr)
		if r.Category != c.cat {
			t.Errorf("Classify(%q).Category = %q, want %q", c.expr, r.Category, c.cat)
		}
		if !reflect.DeepEqual(r.IDs, c.ids) {
			t.Errorf("Classify(%q).IDs = %v, want %v", c.expr, r.IDs, c.ids)
		}
		if r.Risk != Risk(c.cat) {
			t.Errorf("Classify(%q).Risk = %q, want %q", c.expr, r.Risk, Risk(c.cat))
		}
	}
}

func TestCombineTakesMostRestrictive(t *testing.T) {
	r := Combine([]Result{Classify("MIT"), Classify("LGPL-3.0-only")})
	if r.Category != WeakCopyleft {
		t.Fatalf("Combine category = %q, want %q", r.Category, WeakCopyleft)
	}
	if Combine(nil).Category != Unknown {
		t.Fatal("Combine(nil) should be unknown")
	}
}

func TestDenylist(t *testing.T) {
	d := NewDenylist([]string{"AGPL-3.0", "GPL-3.0-only"})
	cases := []struct {
		expr   string
		denied bool
		hit    []string
	}{
		{"MIT", false, nil},
		{"AGPL-3.0-only", true, []string{"AGPL-3.0-only"}},
		{"agpl-3.0", true, []string{"AGPL-3.0-only"}},
		{"AGPL-3.0-only OR MIT", false, []string{"AGPL-3.0-only"}},
		{"MIT AND GPL-3.0-only", true, []string{"GPL-3.0-only"}},
		{"(MIT OR GPL-3.0-only) AND AGPL-3.0-only", true, []string{"GPL-3.0-only", "AGPL-3.0-only"}},
	}
	for _, c := range cases {
		denied, hit := d.Denied(c.expr)
		if denied != c.denied || !reflect.DeepEqual(hit, c.hit) {
			t.Errorf("Denied(%q) = %v %v, want %v %v", c.expr, denied, hit, c.denied, c.hit)
		}
	}
	if denied, _ := (Denylist{}).Denied("AGPL-3.0-only"); denied {
		t.Error("an empty denylist denies nothing")
	}
}

func TestDenylistFromEnv(t *testing.T) {
	t.Setenv("LICENSE_DENYLIST", "none")
	if len(DenylistFromEnv()) != 0 {
		t.Error("none should deny nothing")
	}
	t.Setenv("LICENSE_DENYLIST", "GPL-3.0-only, busl-1.1")
	if got := DenylistFromEnv().IDs(); !reflect.DeepEqual(got, []string{"BUSL-1.1", "GPL-3.0-only"}) {
		t.Errorf("DenylistFromEnv = %v", got)
	}
}
