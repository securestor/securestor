// Package tenantpolicy holds the settings a tenant administrator controls.
//
// Every setting here is enforced by the platform: a value is only offered if
// some code path reads it. Defaults equal the platform's behaviour without
// any setting, so a tenant that never touches its settings behaves exactly as
// before, and a tenant can only tighten what the platform enforces.
package tenantpolicy

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Kind is the type of a setting's value.
type Kind string

const (
	KindBool     Kind = "bool"
	KindInt      Kind = "int"
	KindCIDRList Kind = "cidr_list"
)

// Setting keys.
const (
	KeyPasswordMinLength = "password.min_length"
	KeySessionMaxHours   = "session.max_hours"
	KeyAllowedIPRanges   = "network.allowed_ip_ranges"
	KeyAPIKeysEnabled    = "api_keys.enabled"
	KeyAPIKeyMaxDays     = "api_keys.max_lifetime_days"
)

// Platform limits the settings are bounded by.
const (
	// PlatformPasswordMinLength is the length every password must have.
	PlatformPasswordMinLength = 8
	// PlatformSessionHours is the longest a sign-in lasts (middleware.SessionTTL).
	PlatformSessionHours = 24
	maxIPRanges          = 200
)

// Def describes one setting. The UI renders its form from these.
type Def struct {
	Key      string      `json:"key"`
	Group    string      `json:"group"`
	Kind     Kind        `json:"kind"`
	Default  interface{} `json:"default"`
	Min      *int        `json:"min,omitempty"`
	Max      *int        `json:"max,omitempty"`
	MaxItems int         `json:"max_items,omitempty"`
	Unit     string      `json:"unit,omitempty"`
	// AppliesTo says when a change takes effect, for the UI.
	AppliesTo string `json:"applies_to"`
}

func intp(v int) *int { return &v }

// Schema lists every setting, in display order.
var Schema = []Def{
	{Key: KeyPasswordMinLength, Group: "authentication", Kind: KindInt, Default: PlatformPasswordMinLength,
		Min: intp(PlatformPasswordMinLength), Max: intp(128), Unit: "characters", AppliesTo: "new_passwords"},
	{Key: KeySessionMaxHours, Group: "authentication", Kind: KindInt, Default: PlatformSessionHours,
		Min: intp(1), Max: intp(PlatformSessionHours), Unit: "hours", AppliesTo: "new_sign_ins"},
	{Key: KeyAllowedIPRanges, Group: "network", Kind: KindCIDRList, Default: []string{},
		MaxItems: maxIPRanges, AppliesTo: "immediately"},
	{Key: KeyAPIKeysEnabled, Group: "api_keys", Kind: KindBool, Default: true, AppliesTo: "immediately"},
	{Key: KeyAPIKeyMaxDays, Group: "api_keys", Kind: KindInt, Default: 0,
		Min: intp(0), Max: intp(3650), Unit: "days", AppliesTo: "new_api_keys"},
}

// Lookup returns the definition of key.
func Lookup(key string) (Def, bool) {
	for _, d := range Schema {
		if d.Key == key {
			return d, true
		}
	}
	return Def{}, false
}

// Keys lists the setting keys.
func Keys() []string {
	out := make([]string, len(Schema))
	for i, d := range Schema {
		out[i] = d.Key
	}
	return out
}

// Normalize checks a value decoded from JSON against d and returns it in its
// stored form: bool, int, or a sorted, de-duplicated []string of prefixes.
func (d Def) Normalize(raw interface{}) (interface{}, error) {
	switch d.Kind {
	case KindBool:
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("%s must be true or false", d.Key)
		}
		return b, nil
	case KindInt:
		var n float64
		switch v := raw.(type) {
		case float64:
			n = v
		case int:
			n = float64(v)
		case int64:
			n = float64(v)
		default:
			return nil, fmt.Errorf("%s must be a whole number", d.Key)
		}
		if n != math.Trunc(n) || math.IsInf(n, 0) {
			return nil, fmt.Errorf("%s must be a whole number", d.Key)
		}
		i := int(n)
		if d.Min != nil && i < *d.Min || d.Max != nil && i > *d.Max {
			return nil, fmt.Errorf("%s must be between %d and %d", d.Key, *d.Min, *d.Max)
		}
		return i, nil
	case KindCIDRList:
		var items []string
		switch v := raw.(type) {
		case []string:
			items = v
		case []interface{}:
			for _, it := range v {
				s, ok := it.(string)
				if !ok {
					return nil, fmt.Errorf("%s must be a list of addresses or CIDR ranges", d.Key)
				}
				items = append(items, s)
			}
		default:
			return nil, fmt.Errorf("%s must be a list of addresses or CIDR ranges", d.Key)
		}
		seen := map[string]bool{}
		out := []string{}
		for _, s := range items {
			p, err := ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not an IP address or CIDR range", d.Key, s)
			}
			if p.Bits() == 0 {
				return nil, fmt.Errorf("%s: %q allows every address; leave the list empty instead", d.Key, s)
			}
			if c := p.String(); !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
		if d.MaxItems > 0 && len(out) > d.MaxItems {
			return nil, fmt.Errorf("%s holds at most %d entries", d.Key, d.MaxItems)
		}
		sort.Strings(out)
		return out, nil
	}
	return nil, fmt.Errorf("unknown kind %q", d.Kind)
}

// ParsePrefix accepts a CIDR range or a single address (a /32 or /128) and
// returns it masked, so "10.1.2.3/8" becomes 10.0.0.0/8.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(p.Addr().Unmap(), unmappedBits(p)).Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func unmappedBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		if b := p.Bits() - 96; b >= 0 {
			return b
		}
		return 0
	}
	return p.Bits()
}

// Policy is the effective, typed form of a tenant's settings.
type Policy struct {
	PasswordMinLength int
	SessionMax        time.Duration
	AllowedIPRanges   []netip.Prefix
	APIKeysEnabled    bool
	// APIKeyMaxLifetime is zero when keys may live forever.
	APIKeyMaxLifetime time.Duration
}

// Defaults is the policy of a tenant that has set nothing.
func Defaults() Policy {
	return policyFrom(nil)
}

// FromValues builds the policy that stored values give; values that are
// missing or not valid hold their default.
func FromValues(values map[string]interface{}) Policy { return policyFrom(values) }

// policyFrom builds a policy from stored values, using defaults for anything
// missing or not valid (a stored value is re-checked, never trusted).
func policyFrom(stored map[string]interface{}) Policy {
	v := func(key string) interface{} {
		d, _ := Lookup(key)
		if raw, ok := stored[key]; ok {
			if n, err := d.Normalize(raw); err == nil {
				return n
			}
		}
		n, _ := d.Normalize(d.Default)
		return n
	}
	p := Policy{
		PasswordMinLength: v(KeyPasswordMinLength).(int),
		SessionMax:        time.Duration(v(KeySessionMaxHours).(int)) * time.Hour,
		APIKeysEnabled:    v(KeyAPIKeysEnabled).(bool),
		APIKeyMaxLifetime: time.Duration(v(KeyAPIKeyMaxDays).(int)) * 24 * time.Hour,
	}
	for _, s := range v(KeyAllowedIPRanges).([]string) {
		if pr, err := ParsePrefix(s); err == nil {
			p.AllowedIPRanges = append(p.AllowedIPRanges, pr)
		}
	}
	return p
}

// AllowsIP reports whether a request from ip may use the tenant. With no
// ranges set every address is allowed; with ranges set, an address that
// cannot be parsed is refused.
func (p Policy) AllowsIP(ip string) bool {
	if len(p.AllowedIPRanges) == 0 {
		return true
	}
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, r := range p.AllowedIPRanges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// CheckPassword applies the tenant's password rules on top of the platform's.
func (p Policy) CheckPassword(password string) error {
	if n := len([]rune(password)); n < p.PasswordMinLength {
		return fmt.Errorf("password must be at least %d characters long", p.PasswordMinLength)
	}
	return nil
}

// APIKeyExpiry checks a requested key expiry against the policy and returns
// the expiry to use: a key without one gets the longest allowed.
func (p Policy) APIKeyExpiry(requested *time.Time, now time.Time) (*time.Time, error) {
	if !p.APIKeysEnabled {
		return nil, ErrAPIKeysDisabled
	}
	if p.APIKeyMaxLifetime <= 0 {
		return requested, nil
	}
	limit := now.Add(p.APIKeyMaxLifetime)
	if requested == nil {
		return &limit, nil
	}
	// a minute of slack for clocks and clients that compute "now + N days"
	if requested.After(limit.Add(time.Minute)) {
		days := int(p.APIKeyMaxLifetime / (24 * time.Hour))
		return nil, fmt.Errorf("%w: API keys in this organization expire after at most %d days", ErrAPIKeyLifetime, days)
	}
	return requested, nil
}
