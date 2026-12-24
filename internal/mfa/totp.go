// Package mfa implements two-step verification for password sign-in: TOTP
// authenticator apps (RFC 6238) with one-time recovery codes, a tenant policy
// that requires it, and short-lived challenge tokens that carry a sign-in
// from the password step to the code step.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Period is the TOTP time step; Digits the code length. These are what
	// every authenticator app supports (RFC 6238 defaults, SHA-1).
	Period = 30 * time.Second
	Digits = 6
	// Skew is how many steps either side of now are accepted, for clock drift
	// and typing time (RFC 6238 §5.2 recommends at most one).
	Skew = 1
	// secretBytes is 160 bits, the HMAC-SHA1 block recommended by RFC 4226.
	secretBytes = 20
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random TOTP secret, base32-encoded as apps expect.
func NewSecret() (string, error) {
	raw := make([]byte, secretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return b32.EncodeToString(raw), nil
}

// KeyURI is the otpauth:// URI an app scans from a QR code
// (https://github.com/google/google-authenticator/wiki/Key-Uri-Format).
func KeyURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(Digits))
	q.Set("period", fmt.Sprint(int(Period.Seconds())))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Step is the TOTP counter for t.
func Step(t time.Time) int64 {
	return t.Unix() / int64(Period.Seconds())
}

// code is HOTP (RFC 4226) for one counter.
func code(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, bin%1_000_000)
}

// CodeAt returns the code for secret at t (for tests and tooling).
func CodeAt(secret string, t time.Time) (string, error) {
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return "", err
	}
	return code(key, Step(t)), nil
}

// Validate checks a code against secret at now. It accepts steps within Skew
// of now that are later than lastStep, so a code works once, and returns the
// step it matched.
func Validate(secret, input string, now time.Time, lastStep int64) (int64, bool) {
	input = strings.ReplaceAll(strings.TrimSpace(input), " ", "")
	if len(input) != Digits {
		return 0, false
	}
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil {
		return 0, false
	}
	current := Step(now)
	matched, ok := int64(0), false
	// Check every candidate so timing does not reveal which one matched.
	for d := -Skew; d <= Skew; d++ {
		step := current + int64(d)
		if subtle.ConstantTimeCompare([]byte(code(key, step)), []byte(input)) == 1 && step > lastStep && !ok {
			matched, ok = step, true
		}
	}
	return matched, ok
}
