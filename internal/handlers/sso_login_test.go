package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/middleware"
)

func TestSafeReturnURL(t *testing.T) {
	const base = "https://securestor.example.com"
	cases := map[string]string{
		"":                                      "https://securestor.example.com/",
		"/dashboard?tab=1":                      "https://securestor.example.com/dashboard?tab=1",
		"https://acme.securestor.example.com/x": "https://acme.securestor.example.com/x",
		"https://securestor.example.com/a#frag": "https://securestor.example.com/a",
		"https://evil.com/":                     "https://securestor.example.com/",
		"https://securestor.example.com.evil.com": "https://securestor.example.com/",
		"//evil.com/path":                         "https://securestor.example.com/",
		"/\\evil.com":                             "https://securestor.example.com/",
		"javascript:alert(1)":                     "https://securestor.example.com/",
		"http://securestor.example.com/":          "https://securestor.example.com/", // no downgrade
		"https://user@securestor.example.com/":    "https://securestor.example.com/",
		"dashboard":                               "https://securestor.example.com/",
	}
	for in, want := range cases {
		if got := SafeReturnURL(in, base); got != want {
			t.Errorf("SafeReturnURL(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SafeReturnURL("http://acme.localhost:3000/", "http://localhost:8080"); got != "http://acme.localhost:3000/" {
		t.Errorf("local dev subdomain rejected: %q", got)
	}
}

func TestTokenRedirectURLUsesFragment(t *testing.T) {
	got := TokenRedirectURL("https://a.example.com/home#old", "abc.def+/=")
	if got != "https://a.example.com/home#sso_token=abc.def%2B%2F%3D" {
		t.Fatalf("got %q", got)
	}
}

func TestStatesMatch(t *testing.T) {
	if statesMatch("", "") || statesMatch("a", "b") || !statesMatch("s1", "s1") {
		t.Fatal("state comparison is wrong")
	}
}

func TestRequireTenantAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	own, other := uuid.New(), uuid.New()
	key := "" // the ceiling of an API key; empty: signed in
	run := func(isAdmin bool, callerTenant uuid.UUID, pathTenant string) int {
		guard := middleware.NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (middleware.Account, bool, error) {
			role := "developer"
			if isAdmin {
				role = "admin"
			}
			return middleware.Account{Active: true, Roles: []string{role}}, true, nil
		})
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.New())
			c.Set("tenant_id", callerTenant)
			if key != "" {
				c.Set(middleware.ContextAPIKeyCeiling, key)
			}
		}, guard.Handler())
		r.GET("/tenants/:tenantId/sso/providers", requireTenantAdmin, func(c *gin.Context) { c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tenants/"+pathTenant+"/sso/providers", nil))
		return w.Code
	}
	if code := run(true, own, own.String()); code != http.StatusOK {
		t.Fatalf("own tenant admin: %d", code)
	}
	if code := run(false, own, own.String()); code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", code)
	}
	if code := run(true, own, other.String()); code != http.StatusForbidden {
		t.Fatalf("other tenant: %d", code)
	}
	for key = range map[string]bool{"read": true, "write": true} {
		if code := run(true, own, own.String()); code != http.StatusForbidden {
			t.Errorf("administrator's %s key: %d", key, code)
		}
	}
	if key = "admin"; run(true, own, own.String()) != http.StatusOK {
		t.Error("administration key refused")
	}
	if code := run(true, own, "not-a-uuid"); code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", code)
	}
}

func TestStateCookieIsHTTPOnlyAndScoped(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Forwarded-Proto", "https")
	setSSOStateCookie(c, "st", 600, false)
	ck := w.Header().Get("Set-Cookie")
	for _, want := range []string{"securestor_sso_state=st", "Path=/api/v1/auth/sso", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(ck, want) {
			t.Fatalf("cookie %q missing %q", ck, want)
		}
	}
}

func TestFinishSSOSameHostUsesCookie(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "https://a.example.com/api/v1/auth/sso/callback", nil)

	finishSSO(c, http.StatusFound, "https://a.example.com/home#x", "jwt")

	if loc := w.Header().Get("Location"); loc != "https://a.example.com/home" {
		t.Fatalf("same host must not carry the token in the URL: %q", loc)
	}
	var session *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == middleware.SessionCookie {
			session = ck
		}
	}
	if session == nil || session.Value != "jwt" || !session.HttpOnly {
		t.Fatalf("session cookie not set: %+v", session)
	}
}

func TestFinishSSOOtherHostUsesFragment(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "https://example.com/api/v1/auth/sso/callback", nil)

	finishSSO(c, http.StatusFound, "https://a.example.com/home", "jwt")

	if loc := w.Header().Get("Location"); loc != "https://a.example.com/home#sso_token=jwt" {
		t.Fatalf("other host must get the fragment: %q", loc)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("no cookie for a host it would not reach")
	}
}
