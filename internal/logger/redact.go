package logger

import (
	"regexp"
	"strings"
)

// Redacted replaces a value that must not be logged.
const Redacted = "[REDACTED]"

// sensitiveKeyParts: an attribute whose key contains one of these (case and
// separators ignored) is replaced whole. Personal data is included: logs are
// kept longer and read by more people than the audit trail, which records the
// person behind each action under its own access controls.
var sensitiveKeyParts = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie",
	"apikey", "privatekey", "credential", "session", "otp", "totp",
	"recoverycode", "email", "username", "clientip", "ipaddress", "remoteaddr",
	"phone", "ssn",
}

// SensitiveKey reports whether an attribute named key must be redacted.
func SensitiveKey(key string) bool {
	k := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(strings.ToLower(key))
	if k == "" || strings.HasSuffix(k, "id") && !strings.HasSuffix(k, "sessionid") {
		// tenant_id, user_id, token_id, request_id, ... are references, not secrets
		return false
	}
	for _, p := range sensitiveKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

var scrubbers = []struct {
	re   *regexp.Regexp
	repl string
}{
	// Authorization header values
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`), "$1 " + Redacted},
	// JSON Web Tokens anywhere
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}`), Redacted},
	// key=value and "key": "value" pairs whose key names a secret
	{regexp.MustCompile(`(?i)("?(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret|authorization)"?\s*[:=]\s*)("[^"]*"|[^\s,;&}]+)`), "$1" + Redacted},
	// credentials in URLs (scheme://user:pass@host)
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`), "$1" + Redacted + "@"},
	// email addresses
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "[email]"},
	// SecureStor API keys (ss_ prefix) and common cloud key shapes
	{regexp.MustCompile(`\b(ss_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`), Redacted},
}

// Scrub masks tokens, secrets, URL credentials and email addresses in s.
func Scrub(s string) string {
	if s == "" {
		return s
	}
	for _, sc := range scrubbers {
		s = sc.re.ReplaceAllString(s, sc.repl)
	}
	return s
}
