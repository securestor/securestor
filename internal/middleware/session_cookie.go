package middleware

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// Browser sessions keep the JWT in an HttpOnly cookie, so page scripts (and
// any XSS payload) cannot read it. Because browsers attach cookies on their
// own, state-changing requests authenticated by the cookie must also prove
// they come from our page: the double-submit token below. API clients keep
// using "Authorization: Bearer", which needs no CSRF check.
const (
	SessionCookie = "securestor_session"
	CSRFCookie    = "securestor_csrf"
	CSRFHeader    = "X-CSRF-Token"

	// SessionTTL is the longest a sign-in lasts; a tenant's policy may
	// shorten it (see sessionLifetime).
	SessionTTL = 24 * time.Hour
)

// requestIsHTTPS reports whether the browser reached us over TLS, directly or
// through the proxy in front (which sets X-Forwarded-Proto).
func requestIsHTTPS(c *gin.Context) bool {
	return c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
}

func newCSRFToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SetSessionCookies stores a freshly issued session token for the browser:
// the JWT in an HttpOnly, SameSite=Strict cookie and a new CSRF token in a
// cookie the page can read. Both are host-only and Secure over HTTPS.
func SetSessionCookies(c *gin.Context, token string) {
	secure := requestIsHTTPS(c)
	maxAge := int(SessionTTL / time.Second)
	if exp, ok := TokenExpiry(token); ok {
		if left := int(time.Until(exp) / time.Second); left > 0 && left < maxAge {
			maxAge = left
		}
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(c.Writer, &http.Cookie{
		Name: CSRFCookie, Value: newCSRFToken(), Path: "/", MaxAge: maxAge,
		HttpOnly: false, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

// ClearSessionCookies removes both cookies (sign-out).
func ClearSessionCookies(c *gin.Context) {
	secure := requestIsHTTPS(c)
	for _, name := range []string{SessionCookie, CSRFCookie} {
		http.SetCookie(c.Writer, &http.Cookie{
			Name: name, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: name == SessionCookie, Secure: secure, SameSite: http.SameSiteStrictMode,
		})
	}
}

// RequestToken returns the session token offered with the request: the
// Authorization header first (API clients), then the session cookie
// (browsers). fromCookie tells the caller a CSRF check is due.
func RequestToken(r *http.Request) (token string, fromCookie bool) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(h[len("Bearer "):]), false
	}
	if ck, err := r.Cookie(SessionCookie); err == nil && ck.Value != "" {
		return ck.Value, true
	}
	return "", false
}

// CSRFValid reports whether a cookie-authenticated request may proceed: safe
// methods always may; others must echo the CSRF cookie in X-CSRF-Token.
// Another site can make the browser send our cookies but cannot read them, so
// it cannot fill in the header.
func CSRFValid(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	ck, err := r.Cookie(CSRFCookie)
	if err != nil || ck.Value == "" {
		return false
	}
	header := r.Header.Get(CSRFHeader)
	return header != "" && subtle.ConstantTimeCompare([]byte(header), []byte(ck.Value)) == 1
}
