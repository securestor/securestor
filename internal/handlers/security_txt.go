package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// SecurityTxtConfig holds the coordinated vulnerability disclosure details published in security.txt (RFC 9116).
type SecurityTxtConfig struct {
	Contact       string // comma-separated mailto:, https: or tel: URIs
	PolicyURL     string
	EncryptionURL string
	CanonicalURL  string
	Languages     string
}

// securityTxtValidity is how long each served copy claims to be valid; it is renewed on every request.
const securityTxtValidity = 90 * 24 * time.Hour

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func validHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

func validContact(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch u.Scheme {
	case "mailto":
		return strings.Contains(u.Opaque, "@") && !strings.ContainsAny(raw, " \r\n")
	case "tel":
		return u.Opaque != ""
	case "https":
		return u.Host != ""
	}
	return false
}

// BuildSecurityTxt renders the file. At least one valid Contact is required, and every URL field must be
// valid, so a misconfiguration never publishes a contact that reaches nobody.
// csaf are the addresses of CSAF provider metadata (CSAF 2.0, 7.1.8); one that is not https is left out.
func BuildSecurityTxt(cfg SecurityTxtConfig, now time.Time, csaf ...string) (string, error) {
	contacts := splitList(cfg.Contact)
	if len(contacts) == 0 {
		return "", fmt.Errorf("SECURITY_CONTACT is not set")
	}
	var b strings.Builder
	for _, c := range contacts {
		if !validContact(c) {
			return "", fmt.Errorf("SECURITY_CONTACT entry %q must be a mailto:, https: or tel: URI", c)
		}
		fmt.Fprintf(&b, "Contact: %s\n", c)
	}
	fmt.Fprintf(&b, "Expires: %s\n", now.UTC().Add(securityTxtValidity).Format(time.RFC3339))

	for _, f := range []struct{ field, name, value string }{
		{"Encryption", "SECURITY_ENCRYPTION_URL", cfg.EncryptionURL},
		{"Policy", "SECURITY_POLICY_URL", cfg.PolicyURL},
		{"Canonical", "SECURITY_CANONICAL_URL", cfg.CanonicalURL},
	} {
		if f.value == "" {
			continue
		}
		if !validHTTPS(f.value) {
			return "", fmt.Errorf("%s must be an https URL", f.name)
		}
		fmt.Fprintf(&b, "%s: %s\n", f.field, f.value)
	}
	if langs := splitList(cfg.Languages); len(langs) > 0 {
		fmt.Fprintf(&b, "Preferred-Languages: %s\n", strings.Join(langs, ", "))
	}
	for _, u := range csaf {
		if validHTTPS(u) && !strings.ContainsAny(u, " \r\n") {
			fmt.Fprintf(&b, "CSAF: %s\n", u)
		}
	}
	return b.String(), nil
}

// SecurityTxtHandler serves /.well-known/security.txt without authentication.
type SecurityTxtHandler struct {
	cfg SecurityTxtConfig
	now func() time.Time
	// CSAF returns where a tenant's security advisories are, or everybody's on an
	// address that names no tenant. Nil: this build does not publish any.
	CSAF func(ctx context.Context, tenantSlug string) []string
}

func NewSecurityTxtHandler(cfg SecurityTxtConfig) *SecurityTxtHandler {
	return &SecurityTxtHandler{cfg: cfg, now: time.Now}
}

// Validate reports a configuration problem, or nil when the file can be served.
func (h *SecurityTxtHandler) Validate() error {
	_, err := BuildSecurityTxt(h.cfg, h.now())
	return err
}

func (h *SecurityTxtHandler) RegisterRoutes(r gin.IRoutes) {
	r.GET("/.well-known/security.txt", h.Serve)
}

func (h *SecurityTxtHandler) Serve(c *gin.Context) {
	var csaf []string
	if h.CSAF != nil && h.cfg.Contact != "" {
		csaf = h.CSAF(c.Request.Context(), c.GetString("requested_tenant_slug"))
	}
	body, err := BuildSecurityTxt(h.cfg, h.now(), csaf...)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("Cache-Control", "public, max-age=3600")
	c.Header("Vary", "X-Tenant-Slug") // it can name the tenant instead of the host
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(body))
}
