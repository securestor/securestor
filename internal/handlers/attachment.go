package handlers

import (
	"net/url"
	"strings"
)

// attachment is the Content-Disposition that saves a response under a name. A
// header is ASCII, so other letters go into filename* (RFC 6266); clients that
// do not know it get "_" for them.
func attachment(name string) string {
	plain := true
	ascii := strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || r > 0x7e:
			plain = false
			return '_'
		case r == '"' || r == '\\':
			plain = false
			return '_'
		}
		return r
	}, name)
	header := `attachment; filename="` + ascii + `"`
	if !plain {
		header += `; filename*=UTF-8''` + strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
	}
	return header
}
