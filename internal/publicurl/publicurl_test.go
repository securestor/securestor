package publicurl

import "testing"

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " https://a.example/ ": "https://a.example", "https://a.example:443": "https://a.example", "https://a.example:443/": "https://a.example",
		"https://a.example:8443": "https://a.example:8443", "http://a.example:80": "http://a.example", "http://a.example:443": "http://a.example:443",
		"http://localhost:8080": "http://localhost:8080",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
