package tenantpolicy

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestDefaultsMatchPlatformBehaviour(t *testing.T) {
	p := Defaults()
	if p.PasswordMinLength != PlatformPasswordMinLength || p.SessionMax != 24*time.Hour ||
		!p.APIKeysEnabled || p.APIKeyMaxLifetime != 0 || len(p.AllowedIPRanges) != 0 {
		t.Fatalf("defaults changed platform behaviour: %+v", p)
	}
	if !p.AllowsIP("203.0.113.9") || !p.AllowsIP("unknown") {
		t.Fatal("no ranges must allow every caller")
	}
	if err := p.CheckPassword("Abcdef1!"); err != nil {
		t.Fatal(err)
	}
}

func TestNormalize(t *testing.T) {
	minLen, _ := Lookup(KeyPasswordMinLength)
	for _, bad := range []interface{}{7.0, 129.0, 12.5, "12", true, nil} {
		if _, err := minLen.Normalize(bad); err == nil {
			t.Errorf("min_length accepted %v", bad)
		}
	}
	if v, err := minLen.Normalize(14.0); err != nil || v != 14 {
		t.Fatalf("got %v %v", v, err)
	}

	enabled, _ := Lookup(KeyAPIKeysEnabled)
	if _, err := enabled.Normalize("true"); err == nil {
		t.Error("bool accepted a string")
	}

	ranges, _ := Lookup(KeyAllowedIPRanges)
	got, err := ranges.Normalize([]interface{}{"10.1.2.3/8", "192.168.1.7", "10.0.0.0/8", " 2001:db8::1/32 ", "::ffff:198.51.100.4"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.0/8", "192.168.1.7/32", "198.51.100.4/32", "2001:db8::/32"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, bad := range []interface{}{[]interface{}{"10.0.0.0/33"}, []interface{}{"example.com"}, []interface{}{1.0}, "10.0.0.0/8", []interface{}{"0.0.0.0/0"}} {
		if _, err := ranges.Normalize(bad); err == nil {
			t.Errorf("ranges accepted %v", bad)
		}
	}
	tooMany := make([]interface{}, maxIPRanges+1)
	for i := range tooMany {
		tooMany[i] = "10.0." + itoa(i/256) + "." + itoa(i%256)
	}
	if _, err := ranges.Normalize(tooMany); err == nil {
		t.Error("accepted more ranges than allowed")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}

func TestPolicyFromIgnoresInvalidStoredValues(t *testing.T) {
	p := policyFrom(map[string]interface{}{
		KeyPasswordMinLength: 3.0,                // below the platform minimum
		KeySessionMaxHours:   8.0,                // valid
		KeyAllowedIPRanges:   []interface{}{"x"}, // invalid list
		KeyAPIKeysEnabled:    false,
		KeyAPIKeyMaxDays:     90.0,
		"legacy":             "ignored",
	})
	if p.PasswordMinLength != PlatformPasswordMinLength || p.SessionMax != 8*time.Hour ||
		len(p.AllowedIPRanges) != 0 || p.APIKeysEnabled || p.APIKeyMaxLifetime != 90*24*time.Hour {
		t.Fatalf("unexpected policy %+v", p)
	}
}

func TestAllowsIP(t *testing.T) {
	p := policyFrom(map[string]interface{}{KeyAllowedIPRanges: []interface{}{"10.0.0.0/8", "2001:db8::/32"}})
	for ip, want := range map[string]bool{
		"10.20.30.40":     true,
		"::ffff:10.1.1.1": true,
		"2001:db8:1::5":   true,
		"192.168.0.1":     false,
		"2001:db9::1":     false,
		"unknown":         false,
		"":                false,
		"fe80::1%eth0":    false,
		"10.0.0.1%eth0":   false,
	} {
		if got := p.AllowsIP(ip); got != want {
			t.Errorf("AllowsIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestCheckPasswordCountsCharacters(t *testing.T) {
	p := policyFrom(map[string]interface{}{KeyPasswordMinLength: 12.0})
	if err := p.CheckPassword("Abcdef1!xyz"); err == nil {
		t.Error("11 characters accepted with a minimum of 12")
	}
	if err := p.CheckPassword("Äbcdéf1!xyzü"); err != nil {
		t.Errorf("12 characters (multi-byte) refused: %v", err)
	}
}

func TestAPIKeyExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	in := func(d time.Duration) *time.Time { v := now.Add(d); return &v }

	if got, err := Defaults().APIKeyExpiry(nil, now); err != nil || got != nil {
		t.Fatalf("no limit: got %v %v", got, err)
	}
	off := policyFrom(map[string]interface{}{KeyAPIKeysEnabled: false})
	if _, err := off.APIKeyExpiry(nil, now); !errors.Is(err, ErrAPIKeysDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	limited := policyFrom(map[string]interface{}{KeyAPIKeyMaxDays: 90.0})
	if got, err := limited.APIKeyExpiry(nil, now); err != nil || !got.Equal(*in(90 * 24 * time.Hour)) {
		t.Fatalf("missing expiry must default to the limit: %v %v", got, err)
	}
	if got, err := limited.APIKeyExpiry(in(30*24*time.Hour), now); err != nil || !got.Equal(*in(30 * 24 * time.Hour)) {
		t.Fatalf("shorter expiry kept: %v %v", got, err)
	}
	if _, err := limited.APIKeyExpiry(in(91*24*time.Hour), now); !errors.Is(err, ErrAPIKeyLifetime) {
		t.Fatalf("longer expiry refused: %v", err)
	}
}

func TestDiffAndGroups(t *testing.T) {
	before, _ := effective(nil)
	after, overridden := effective(map[string]interface{}{KeySessionMaxHours: 8.0, KeyAPIKeyMaxDays: 30.0})
	if !reflect.DeepEqual(overridden, []string{KeySessionMaxHours, KeyAPIKeyMaxDays}) {
		t.Fatalf("overridden %v", overridden)
	}
	changes := diff(before, after)
	if len(changes) != 2 || changes[0].Key != KeySessionMaxHours || changes[0].Old != 24 || changes[0].New != 8 {
		t.Fatalf("changes %+v", changes)
	}
	if g := groupsOf([]string{KeySessionMaxHours, KeyPasswordMinLength}); !reflect.DeepEqual(g, []string{"authentication"}) {
		t.Fatalf("groups %v", g)
	}
}

func TestForWithoutServiceUsesDefaults(t *testing.T) {
	p, err := For(nil, [16]byte{1}) //nolint:staticcheck // nil ctx is fine without a service
	if err != nil || !reflect.DeepEqual(p, Defaults()) {
		t.Fatalf("got %+v %v", p, err)
	}
}
