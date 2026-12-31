package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/ratelimit"
)

func limitedRouter(t *testing.T, limits RateLimits, trusted []string) (*gin.Engine, *string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if err := r.SetTrustedProxies(trusted); err != nil {
		t.Fatal(err)
	}
	r.Use(ClientRateLimit(ratelimit.NewMemoryStore(0), limits))
	seen := new(string)
	ok := func(c *gin.Context) { *seen = auth.ClientIP(c.Request.Context()); c.Status(http.StatusOK) }
	r.POST("/api/auth/login", ok)
	r.GET("/api/v1/repositories", ok)
	r.GET("/api/v1/health/live", ok)
	r.GET("/v2/*path", ok)
	return r, seen
}

func call(r *gin.Engine, method, path, remote, xff string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = remote + ":40000"
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestLoginIsLimitedPerIP(t *testing.T) {
	r, _ := limitedRouter(t, RateLimits{Auth: ratelimit.PerMinute(3, 3)}, nil)
	for i := 0; i < 3; i++ {
		if w := call(r, "POST", "/api/auth/login", "198.51.100.7", ""); w.Code != http.StatusOK {
			t.Fatalf("attempt %d: %d", i+1, w.Code)
		}
	}
	w := call(r, "POST", "/api/auth/login", "198.51.100.7", "")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("4th login: %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" || w.Header().Get("RateLimit-Limit") != "3" {
		t.Fatalf("missing rate limit headers: %v", w.Header())
	}
	if w := call(r, "POST", "/api/auth/login", "198.51.100.8", ""); w.Code != http.StatusOK {
		t.Fatalf("another IP was limited too: %d", w.Code)
	}
	// Other endpoints use their own budget
	if w := call(r, "GET", "/api/v1/repositories", "198.51.100.7", ""); w.Code != http.StatusOK {
		t.Fatalf("API call limited by the login budget: %d", w.Code)
	}
}

// Without a trusted proxy, X-Forwarded-For is ignored: an attacker cannot
// rotate a header to get a fresh budget.
func TestForwardedForIsIgnoredFromUntrustedPeers(t *testing.T) {
	r, seen := limitedRouter(t, RateLimits{Auth: ratelimit.PerMinute(2, 2)}, nil)
	for i, fake := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		w := call(r, "POST", "/api/auth/login", "198.51.100.7", fake)
		if i < 2 && w.Code != http.StatusOK {
			t.Fatalf("attempt %d: %d", i+1, w.Code)
		}
		if i == 2 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("spoofed header bought a new budget: %d", w.Code)
		}
	}
	if *seen != "198.51.100.7" {
		t.Fatalf("client IP %q, want the peer address", *seen)
	}
}

func TestForwardedForIsUsedBehindTrustedProxy(t *testing.T) {
	r, seen := limitedRouter(t, RateLimits{}, []string{"10.0.0.0/8"})
	call(r, "GET", "/api/v1/repositories", "10.1.2.3", "203.0.113.50")
	if *seen != "203.0.113.50" {
		t.Fatalf("client IP %q, want the forwarded address", *seen)
	}
}

func TestHealthIsNotLimited(t *testing.T) {
	r, _ := limitedRouter(t, RateLimits{IP: ratelimit.PerMinute(1, 1)}, nil)
	for i := 0; i < 5; i++ {
		if w := call(r, "GET", "/api/v1/health/live", "198.51.100.7", ""); w.Code != http.StatusOK {
			t.Fatalf("health probe limited: %d", w.Code)
		}
	}
}

func TestRegistryHasItsOwnBudget(t *testing.T) {
	r, _ := limitedRouter(t, RateLimits{IP: ratelimit.PerMinute(1, 1), Registry: ratelimit.PerMinute(100, 50)}, nil)
	for i := 0; i < 10; i++ {
		if w := call(r, "GET", "/v2/app/manifests/1.0", "198.51.100.7", ""); w.Code != http.StatusOK {
			t.Fatalf("registry pull %d limited: %d", i+1, w.Code)
		}
	}
}

func TestUserRateLimitIsPerUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := ratelimit.NewMemoryStore(0)
	alice, bob := uuid.New(), uuid.New()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if c.GetHeader("X-User") == "bob" {
			c.Set("user_id", bob)
		} else {
			c.Set("user_id", alice)
		}
	})
	r.Use(UserRateLimit(store, ratelimit.PerMinute(2, 2)))
	r.GET("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
	get := func(user string) int {
		req := httptest.NewRequest("GET", "/x", nil)
		req.Header.Set("X-User", user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	get("alice")
	get("alice")
	if code := get("alice"); code != http.StatusTooManyRequests {
		t.Fatalf("alice's 3rd request: %d, want 429", code)
	}
	if code := get("bob"); code != http.StatusOK {
		t.Fatalf("bob limited by alice's budget: %d", code)
	}
}

func TestPublicAdvisoriesHaveTheirOwnLimit(t *testing.T) {
	limits := DefaultRateLimits()
	for path, want := range map[string]string{"/csaf/alpha/": "public", "/csaf": "public", "/csafx": "ip", "/api/notices/unsubscribe/x": "public", "/api/v1/advisories/publication": "ip"} {
		if bucket, _, ok := limits.classify("GET", path); bucket != want || !ok {
			t.Errorf("%s: %q %v", path, bucket, ok)
		}
	}
	if _, _, ok := (RateLimits{}).classify("GET", "/csaf/alpha/"); ok {
		t.Error("limited although the limits are off")
	}
}
