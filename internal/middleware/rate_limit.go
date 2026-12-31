package middleware

import (
	"context"
	"fmt"
	"github.com/securestor/securestor/internal/metrics"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/ratelimit"
)

// RateLimits are the request limits applied to the API. A zero limit is off.
type RateLimits struct {
	// Auth limits each client IP on the sign-in and account-recovery
	// endpoints (login, password reset, invitations, SSO callbacks).
	Auth ratelimit.Limit
	// IP limits each client IP on every other endpoint, before authentication.
	IP ratelimit.Limit
	// Registry limits each client IP on the native registries (/v2, /npm,
	// /pypi, /maven, /helm). CI behind one NAT address pulls a lot, so this is
	// higher than IP.
	Registry ratelimit.Limit
	// Public limits each client IP on the public security advisories (/csaf),
	// which anyone can read without signing in.
	Public ratelimit.Limit
	// User limits each signed-in user (or API key owner) on /api.
	User ratelimit.Limit
}

// DefaultRateLimits suit a shared installation; operators tune them with the
// RATE_LIMIT_* settings.
func DefaultRateLimits() RateLimits {
	return RateLimits{
		Auth:     ratelimit.PerMinute(20, 10),
		IP:       ratelimit.PerMinute(3000, 600),
		Registry: ratelimit.PerMinute(12000, 2000),
		Public:   ratelimit.PerMinute(600, 150),
		User:     ratelimit.PerMinute(1200, 300),
	}
}

// authPaths are the public endpoints that take credentials or recovery tokens.
var authPaths = map[string]bool{
	"/api/auth/login":                true,
	"/api/auth/password/forgot":      true,
	"/api/auth/password/reset":       true,
	"/api/auth/password/reset/check": true,
	"/api/auth/invites/preview":      true,
	"/api/auth/invites/accept":       true,
	"/api/auth/mfa/verify":           true,
	"/api/auth/mfa/enroll/start":     true,
	"/api/auth/mfa/enroll/confirm":   true,
}

var registryPrefixes = []string{"/v2/", "/v2", "/npm/", "/pypi/", "/maven/", "/helm/", "/nuget/", "/go/", "/cargo/", "/apt/", "/rpm/", "/conan/", "/hf/", "/terraform/"}

// classify picks the limit for a request before authentication. ok is false
// for requests that are not limited.
func (l RateLimits) classify(method, path string) (bucket string, limit ratelimit.Limit, ok bool) {
	switch {
	case method == http.MethodOptions,
		strings.HasPrefix(path, "/api/v1/health/"),
		strings.HasPrefix(path, "/.well-known/"):
		return "", ratelimit.Limit{}, false
	case authPaths[path], strings.HasPrefix(path, "/api/v1/auth/sso/"):
		return "auth", l.Auth, l.Auth.Valid()
	case path == "/csaf", strings.HasPrefix(path, "/csaf/"), strings.HasPrefix(path, "/api/notices/"):
		return "public", l.Public, l.Public.Valid()
	}
	for _, p := range registryPrefixes {
		if path == p || strings.HasPrefix(path, p) {
			return "registry", l.Registry, l.Registry.Valid()
		}
	}
	return "ip", l.IP, l.IP.Valid()
}

// ClientRateLimit limits each client IP and records the IP in the request
// context (see auth.ClientIP) for lockout. Mount it on the engine, after
// Recovery; the IP comes from gin's ClientIP, so set trusted proxies first.
func ClientRateLimit(store ratelimit.Store, limits RateLimits) gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()
		c.Request = c.Request.WithContext(auth.WithClientIP(c.Request.Context(), ip))
		bucket, limit, ok := limits.classify(c.Request.Method, c.Request.URL.Path)
		if !ok {
			c.Next()
			return
		}
		if !allow(c, store, bucket+":"+ip, limit) {
			return
		}
		c.Next()
	}
}

// UserRateLimit limits each signed-in user. Mount it after authentication.
func UserRateLimit(store ratelimit.Store, limit ratelimit.Limit) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !limit.Valid() {
			c.Next()
			return
		}
		var key string
		switch v, _ := c.Get("user_id"); id := v.(type) {
		case uuid.UUID:
			key = id.String()
		case string:
			key = id
		}
		if key == "" {
			c.Next()
			return
		}
		if !allow(c, store, "user:"+key, limit) {
			return
		}
		c.Next()
	}
}

// allow checks one request and sets the RateLimit headers (IETF
// draft-ietf-httpapi-ratelimit-headers). It answers 429 and returns false when
// the request is over the limit.
func allow(c *gin.Context, store ratelimit.Store, key string, limit ratelimit.Limit) bool {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 250*time.Millisecond)
	defer cancel()
	res, err := store.Allow(ctx, key, limit)
	if err != nil {
		// The store already falls back to memory; an error here is a bug, and
		// refusing every request for it would be an outage.
		return true
	}
	h := c.Writer.Header()
	h.Set("RateLimit-Limit", fmt.Sprintf("%d", limit.Burst))
	h.Set("RateLimit-Remaining", fmt.Sprintf("%d", res.Remaining))
	h.Set("RateLimit-Reset", fmt.Sprintf("%d", ceilSeconds(res.ResetAfter)))
	if res.Allowed {
		return true
	}
	retry := ceilSeconds(res.RetryAfter)
	h.Set("Retry-After", fmt.Sprintf("%d", retry))
	metrics.Security("rate_limited", strings.SplitN(key, ":", 2)[0])
	c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
		"error":       "rate_limited",
		"message":     fmt.Sprintf("Too many requests. Try again in %d seconds.", retry),
		"retry_after": retry,
	})
	return false
}

func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(math.Ceil(d.Seconds()))
}
