package middleware

import (
	"net/url"
	"strings"
)

// OriginPolicy decides which browser origins may call the API or open a WebSocket.
// Origins are parsed and compared by host; substring matching would accept hosts such as
// "securestor.io.attacker.example".
type OriginPolicy struct {
	allowLocalhost bool
	exact          map[string]bool
	baseDomains    []string
}

// NewOriginPolicy builds a policy.
//   - allowLocalhost permits localhost, *.localhost and 127.0.0.1 on any port (development and CI).
//   - origins are exact scheme://host[:port] values.
//   - baseDomains permit the domain itself and any subdomain, over http or https.
func NewOriginPolicy(allowLocalhost bool, origins, baseDomains []string) *OriginPolicy {
	p := &OriginPolicy{allowLocalhost: allowLocalhost, exact: map[string]bool{}}
	for _, o := range origins {
		if n := normalizeOrigin(o); n != "" {
			p.exact[n] = true
		}
	}
	for _, d := range baseDomains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			p.baseDomains = append(p.baseDomains, strings.TrimPrefix(d, "."))
		}
	}
	return p
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

// Allowed reports whether a request from the given Origin header value is permitted.
// An empty origin (non-browser client) is allowed; such clients must still authenticate.
func (p *OriginPolicy) Allowed(origin string) bool {
	if origin == "" {
		return true
	}
	norm := normalizeOrigin(origin)
	if norm == "" {
		return false
	}
	if p.exact[norm] {
		return true
	}
	u, _ := url.Parse(norm)
	host := u.Hostname()
	if p.allowLocalhost && (host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".localhost")) {
		return true
	}
	for _, d := range p.baseDomains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
