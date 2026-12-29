package handlers

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
)

const ssoStateCookie = "securestor_sso_state"

// TokenIssuer creates a SecureStor session token (JWT) for a signed-in user.
type TokenIssuer func(ctx context.Context, userID uuid.UUID) (string, error)

type sessionLimitKey struct{}

// SessionLimit returns the longest a session being issued in ctx may last, by
// the identity provider's settings; 0 is no limit.
func SessionLimit(ctx context.Context) time.Duration {
	d, _ := ctx.Value(sessionLimitKey{}).(time.Duration)
	return d
}

func withSessionLimit(ctx context.Context, d time.Duration) context.Context {
	return context.WithValue(ctx, sessionLimitKey{}, d)
}

// SetTokenIssuer wires the token issuer used to finish SSO logins. It must
// respect SessionLimit.
func (h *SSOHandler) SetTokenIssuer(issue TokenIssuer) { h.issueToken = issue }

// ListLoginProviders lists a tenant's enabled OIDC and SAML providers for the login page.
// GET /api/v1/auth/sso/providers?tenant=<slug>
// Only the id, display name and type are returned, and whether passwords are off.
func (h *SSOHandler) ListLoginProviders(c *gin.Context) {
	tenantID, err := h.resolveTenantID(c.Request.Context(), c.Query("tenant"))
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"providers": []gin.H{}})
		return
	}
	providers, err := h.ssoService.ListSSOProviders(c.Request.Context(), tenantID, false)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list providers"})
		return
	}
	out := make([]gin.H, 0, len(providers))
	for _, p := range providers {
		if p.Enabled && (p.ProviderType == "oidc" || p.ProviderType == "saml") {
			out = append(out, gin.H{"provider_id": p.ProviderID, "provider_name": p.ProviderName, "provider_type": p.ProviderType})
		}
	}
	off, err := h.ssoService.PasswordsOff(c.Request.Context(), tenantID)
	if err != nil { // only a hint for the page; sign-in checks it again
		slog.WarnContext(c.Request.Context(), "sign-in page cannot tell whether SSO is enforced", "component", "sso", "tenant_id", tenantID, "error", err)
	}
	c.JSON(http.StatusOK, gin.H{"providers": out, "sso_required": off})
}

// requireTenantAdmin allows tenant admins to manage only their own tenant's SSO.
// It must run after the JWT middleware.
func requireTenantAdmin(c *gin.Context) {
	if !middleware.CallerIsAdmin(c) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Admin role required"})
		return
	}
	pathTenant, err := uuid.Parse(c.Param("tenantId"))
	if err != nil {
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
		return
	}
	callerTenant, _ := c.Get("tenant_id")
	if id, ok := callerTenant.(uuid.UUID); !ok || id != pathTenant {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cannot manage another tenant's SSO"})
		return
	}
	c.Next()
}

// SafeReturnURL resolves where to send the browser after login. It accepts a
// path ("/dashboard") or an absolute URL on the public host or one of its
// subdomains (tenant UIs); anything else falls back to the public root.
func SafeReturnURL(raw, publicBase string) string {
	base, err := url.Parse(publicBase)
	if err != nil || base.Host == "" {
		return "/"
	}
	root := base.Scheme + "://" + base.Host + "/"
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return root
	}
	if strings.ContainsAny(raw, "\\\r\n\t") {
		return root
	}
	u, err := url.Parse(raw)
	if err != nil {
		return root
	}
	if !u.IsAbs() {
		if u.Host != "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
			return root
		}
		return base.Scheme + "://" + base.Host + u.EscapedPath() + querySuffix(u)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && base.Scheme == "http") {
		return root
	}
	host, baseHost := strings.ToLower(u.Hostname()), strings.ToLower(base.Hostname())
	if u.User != nil || (host != baseHost && !strings.HasSuffix(host, "."+baseHost)) {
		return root
	}
	u.Fragment = ""
	return u.String()
}

func querySuffix(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	return "?" + u.RawQuery
}

// TokenRedirectURL appends the token as a URL fragment: browsers never send
// fragments to servers, so the token stays out of server and proxy logs.
func TokenRedirectURL(returnURL, token string) string {
	if i := strings.IndexByte(returnURL, '#'); i >= 0 {
		returnURL = returnURL[:i]
	}
	return returnURL + "#sso_token=" + url.QueryEscape(token)
}

// finishSSO hands the new session to the browser. When the page to return to
// is on this host, the session goes into the HttpOnly cookie and the token
// never reaches page scripts. Otherwise the cookie would not apply there, so
// the token travels in the fragment and the page moves it into a cookie on its
// own host at once (POST /api/auth/session).
func finishSSO(c *gin.Context, status int, returnURL, token string) {
	c.Header("Cache-Control", "no-store")
	c.Header("Referrer-Policy", "no-referrer")
	if u, err := url.Parse(returnURL); err == nil && strings.EqualFold(u.Host, c.Request.Host) {
		middleware.SetSessionCookies(c, token)
		u.Fragment = ""
		c.Redirect(status, u.String())
		return
	}
	c.Redirect(status, TokenRedirectURL(returnURL, token))
}

func statesMatch(cookie, state string) bool {
	return cookie != "" && subtle.ConstantTimeCompare([]byte(cookie), []byte(state)) == 1
}

// setSSOStateCookie sets the HttpOnly login-state cookie. crossSitePost is for
// SAML: the IdP posts the response from its own site, and browsers only send
// SameSite=None cookies (which must be Secure) on such requests. Over plain
// HTTP (local development) it falls back to Lax, which works when the IdP is
// on the same site (e.g. another localhost port).
func setSSOStateCookie(c *gin.Context, value string, maxAge int, crossSitePost bool) {
	secure := c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
	mode := http.SameSiteLaxMode
	if crossSitePost && secure {
		mode = http.SameSiteNoneMode
	}
	c.SetSameSite(mode)
	c.SetCookie(ssoStateCookie, value, maxAge, "/api/v1/auth/sso", "", secure, true)
}

// The methods below are what a module for another sign-in protocol works with
// (extension.SignIn): it receives the identity provider's answer on a route of
// its own and leaves the rest to them.

// AddProtocol adds a sign-in protocol for a provider type.
func (h *SSOHandler) AddProtocol(providerType string, p auth.SSOProtocol) {
	h.ssoService.AddProtocol(providerType, p)
}

// SSOProvider returns a provider by its ID alone, for a protocol's public
// per-provider pages.
func (h *SSOHandler) SSOProvider(ctx context.Context, providerID uuid.UUID) (*models.SSOProviderConfig, error) {
	return h.ssoService.GetSSOProviderByID(ctx, providerID)
}

// ProtocolAllowed reports whether the plan and this build include sign-in with
// a provider type, answering 403 if not.
func (h *SSOHandler) ProtocolAllowed(c *gin.Context, providerType string) bool {
	return !strings.EqualFold(providerType, "saml") || h.samlLicensed(c)
}

// EndLogin removes the login-state cookie of a login that ends with a POST from
// the identity provider's site.
func (h *SSOHandler) EndLogin(c *gin.Context) { setSSOStateCookie(c, "", -1, true) }

// CompleteLogin finishes such a login: the browser must be the one it was
// started in, the state is used up, the protocol verifies the answer, and the
// browser gets its session. method names the sign-in in the audit log.
func (h *SSOHandler) CompleteLogin(c *gin.Context, providerID uuid.UUID, state, answer, method string) {
	cookieState, _ := c.Cookie(ssoStateCookie)
	if !statesMatch(cookieState, state) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "login session mismatch; start the sign-in again from the same browser"})
		return
	}
	if h.issueToken == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "SSO token issuing is not configured"})
		return
	}
	authResult, user, err := h.ssoService.HandleSSOCallback(c.Request.Context(), state, answer, providerID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "single sign-on failed"})
		return
	}
	token, err := h.issueToken(withSessionLimit(c.Request.Context(), authResult.SessionLimit), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to issue session token"})
		return
	}
	h.recordSignIn(c, user, method)
	// 303: the browser follows with a GET, not a re-POST of the answer
	finishSSO(c, http.StatusSeeOther, authResult.ReturnURL, token)
}
