package middleware

import "testing"

func TestOriginPolicy(t *testing.T) {
	dev := NewOriginPolicy(true, []string{"https://console.customer.example"}, []string{"securestor.io"})
	prod := NewOriginPolicy(false, []string{"https://console.customer.example"}, []string{"securestor.io"})

	tests := []struct {
		name   string
		policy *OriginPolicy
		origin string
		want   bool
	}{
		{"no origin (non-browser)", prod, "", true},
		{"exact origin", prod, "https://console.customer.example", true},
		{"exact origin other scheme", prod, "http://console.customer.example", false},
		{"base domain", prod, "https://securestor.io", true},
		{"tenant subdomain", prod, "https://alpha.securestor.io", true},
		{"suffix attack", prod, "https://securestor.io.attacker.example", false},
		{"prefix attack", prod, "https://evilsecurestor.io", false},
		{"userinfo trick", prod, "https://securestor.io@attacker.example", false},
		{"localhost in dev", dev, "http://localhost:3000", true},
		{"tenant localhost subdomain in dev", dev, "http://alpha.localhost:3000", true},
		{"loopback in dev", dev, "http://127.0.0.1:8080", true},
		{"localhost suffix attack in dev", dev, "http://localhost:3000.attacker.example", false},
		{"localhost in production", prod, "http://localhost:3000", false},
		{"non-http scheme", dev, "file://localhost", false},
		{"null origin", dev, "null", false},
		{"origin with path", dev, "http://localhost:3000/x", false},
	}
	for _, tt := range tests {
		if got := tt.policy.Allowed(tt.origin); got != tt.want {
			t.Errorf("%s: Allowed(%q) = %v, want %v", tt.name, tt.origin, got, tt.want)
		}
	}
}
