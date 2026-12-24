// Package publicurl reads PUBLIC_URL, the origin clients reach SecureStor on.
package publicurl

import (
	"os"
	"strings"
)

// FromEnv returns PUBLIC_URL without a trailing slash, or "" when it is not set.
func FromEnv() string { return Normalize(os.Getenv("PUBLIC_URL")) }

// Normalize drops surrounding space, trailing slashes and the scheme's default port. The
// compose file always writes the port (it cannot leave out 443 only), while identity providers
// compare callback URLs and SAML entity IDs as text, so https://host:443 must read https://host.
func Normalize(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	switch {
	case strings.HasPrefix(u, "https://"):
		return strings.TrimSuffix(u, ":443")
	case strings.HasPrefix(u, "http://"):
		return strings.TrimSuffix(u, ":80")
	}
	return u
}
