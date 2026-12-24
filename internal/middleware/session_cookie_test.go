package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSetSessionCookies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/auth/login", nil)
	c.Request.Header.Set("X-Forwarded-Proto", "https")

	SetSessionCookies(c, "jwt")

	got := map[string]*http.Cookie{}
	for _, ck := range w.Result().Cookies() {
		got[ck.Name] = ck
	}
	s, csrf := got[SessionCookie], got[CSRFCookie]
	if s == nil || csrf == nil {
		t.Fatalf("both cookies must be set, got %v", got)
	}
	if s.Value != "jwt" || !s.HttpOnly || !s.Secure || s.SameSite != http.SameSiteStrictMode || s.Path != "/" {
		t.Errorf("session cookie must be HttpOnly, Secure, SameSite=Strict: %+v", s)
	}
	if csrf.HttpOnly || len(csrf.Value) < 40 || !csrf.Secure {
		t.Errorf("CSRF cookie must be readable, random and Secure: %+v", csrf)
	}
}

func TestRequestToken(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if tok, _ := RequestToken(r); tok != "" {
		t.Fatalf("no credentials: got %q", tok)
	}
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: "ck"})
	if tok, fromCookie := RequestToken(r); tok != "ck" || !fromCookie {
		t.Fatalf("cookie: got %q %v", tok, fromCookie)
	}
	r.Header.Set("Authorization", "Bearer hdr")
	if tok, fromCookie := RequestToken(r); tok != "hdr" || fromCookie {
		t.Fatalf("header must win: got %q %v", tok, fromCookie)
	}
}

func TestCSRFValid(t *testing.T) {
	withCookie := func(method, header string) *http.Request {
		r := httptest.NewRequest(method, "/", nil)
		r.AddCookie(&http.Cookie{Name: CSRFCookie, Value: "tok"})
		if header != "" {
			r.Header.Set(CSRFHeader, header)
		}
		return r
	}
	cases := []struct {
		name string
		r    *http.Request
		want bool
	}{
		{"GET needs nothing", httptest.NewRequest(http.MethodGet, "/", nil), true},
		{"POST without header", withCookie(http.MethodPost, ""), false},
		{"POST with wrong header", withCookie(http.MethodPost, "other"), false},
		{"POST with matching header", withCookie(http.MethodPost, "tok"), true},
		{"DELETE with matching header", withCookie(http.MethodDelete, "tok"), true},
		{"POST without cookie", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set(CSRFHeader, "tok")
			return r
		}(), false},
	}
	for _, c := range cases {
		if got := CSRFValid(c.r); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRequireAuthCookieNeedsCSRF(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := NewGinJWTAuth(&JWTAuth{jwtSecret: []byte("test-secret")})
	router := gin.New()
	router.POST("/x", m.RequireAuth(), func(c *gin.Context) { c.Status(http.StatusOK) })

	r := httptest.NewRequest(http.MethodPost, "/x", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: "any"})
	r.AddCookie(&http.Cookie{Name: CSRFCookie, Value: "tok"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cookie POST without CSRF header: got %d, want 403", w.Code)
	}
}
