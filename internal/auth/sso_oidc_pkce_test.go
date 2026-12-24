package auth

import "testing"

func TestCodeVerifierIsRandom(t *testing.T) {
	a, b := generateCodeVerifier(), generateCodeVerifier()
	if a == b || a == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || len(a) < 43 {
		t.Fatalf("weak PKCE verifiers: %q %q", a, b)
	}
}

func TestPublicBaseURL(t *testing.T) {
	t.Setenv("PUBLIC_URL", " https://repo.example.com/ ")
	if got := PublicBaseURL(); got != "https://repo.example.com" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("PUBLIC_URL", "")
	if got := PublicBaseURL(); got != "http://localhost:8080" {
		t.Fatalf("default %q", got)
	}
}
