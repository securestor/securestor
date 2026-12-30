package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

var securityNow = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func TestBuildSecurityTxt(t *testing.T) {
	got, err := BuildSecurityTxt(SecurityTxtConfig{
		Contact:       "mailto:security@example.com, https://example.com/report",
		PolicyURL:     "https://example.com/security",
		EncryptionURL: "https://example.com/pgp.asc",
		CanonicalURL:  "https://example.com/.well-known/security.txt",
		Languages:     "en, da",
	}, securityNow)
	if err != nil {
		t.Fatal(err)
	}
	want := "Contact: mailto:security@example.com\n" +
		"Contact: https://example.com/report\n" +
		"Expires: 2027-02-28T12:00:00Z\n" +
		"Encryption: https://example.com/pgp.asc\n" +
		"Policy: https://example.com/security\n" +
		"Canonical: https://example.com/.well-known/security.txt\n" +
		"Preferred-Languages: en, da\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestBuildSecurityTxtRejectsBadConfig(t *testing.T) {
	cases := map[string]SecurityTxtConfig{
		"no contact":        {},
		"plain email":       {Contact: "security@example.com"},
		"http contact":      {Contact: "http://example.com/report"},
		"mailto no address": {Contact: "mailto:nobody"},
		"header injection":  {Contact: "mailto:a@example.com\nExpires: never"},
		"http policy":       {Contact: "mailto:a@example.com", PolicyURL: "http://example.com/p"},
		"bad canonical":     {Contact: "mailto:a@example.com", CanonicalURL: "not a url"},
	}
	for name, cfg := range cases {
		if _, err := BuildSecurityTxt(cfg, securityNow); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSecurityTxtHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	serve := func(cfg SecurityTxtConfig) *httptest.ResponseRecorder {
		r := gin.New()
		h := NewSecurityTxtHandler(cfg)
		h.now = func() time.Time { return securityNow }
		h.RegisterRoutes(r)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
		return w
	}

	w := serve(SecurityTxtConfig{Contact: "mailto:security@example.com"})
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(w.Body.String(), "Contact: mailto:security@example.com\n") {
		t.Fatalf("%d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}

	if w := serve(SecurityTxtConfig{}); w.Code != http.StatusNotFound {
		t.Fatalf("unconfigured file must not be published: %d", w.Code)
	}
}

func TestSecurityTxtNamesPublicAdvisories(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var asked []string
	h := NewSecurityTxtHandler(SecurityTxtConfig{Contact: "mailto:security@example.com"})
	h.CSAF = func(_ context.Context, slug string) []string {
		asked = append(asked, slug)
		return []string{"https://example.com/csaf/alpha/provider-metadata.json", "http://example.com/x", "https://example.com/a\nContact: mailto:evil@example.com"}
	}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("requested_tenant_slug", "alpha") })
	h.RegisterRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if body := w.Body.String(); !strings.Contains(body, "\nCSAF: https://example.com/csaf/alpha/provider-metadata.json\n") ||
		strings.Count(body, "CSAF:") != 1 || strings.Contains(body, "evil") {
		t.Errorf("body: %s", body)
	}
	if len(asked) != 1 || asked[0] != "alpha" || w.Header().Get("Vary") == "" {
		t.Errorf("asked for %v, Vary %q", asked, w.Header().Get("Vary"))
	}
}
