package middleware

import "testing"

func TestExtractTenantSlug(t *testing.T) {
	bases := []string{"localhost", " Example.com ", "", "eu.example.org"}
	for host, want := range map[string]string{
		"localhost":                "",
		"localhost:8443":           "",
		"alpha.localhost:3000":     "alpha",
		"127.0.0.1:8080":           "",
		"192.168.1.50":             "",
		"[::1]:8080":               "",
		"::1":                      "",
		"example.com":              "",
		"alpha.example.com":        "alpha",
		"ALPHA.Example.com:443":    "alpha",
		"alpha.example.com.":       "alpha",
		"api.alpha.example.com":    "",
		"alpha.badexample.com":     "",
		"alpha.eu.example.org":     "alpha",
		"securestor.somewhere.net": "",
		"myserver.lan":             "",
		"":                         "",
	} {
		if got := extractTenantSlug(host, bases); got != want {
			t.Errorf("%q: tenant %q, want %q", host, got, want)
		}
	}
}
