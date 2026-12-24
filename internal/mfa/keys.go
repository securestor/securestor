package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"
)

// Keys protects TOTP secrets at rest (AES-256-GCM) and signs challenge tokens
// (HMAC-SHA256). Both keys are derived with HKDF from one root secret, so the
// operator manages a single value (MFA_SECRET_KEY).
type Keys struct {
	aead      cipher.AEAD
	challenge []byte
}

// NewKeys derives the keys from root. Changing root makes stored TOTP secrets
// unreadable, so users would have to enroll again.
func NewKeys(root []byte) (*Keys, error) {
	if len(root) < 32 {
		return nil, errors.New("mfa: root key must be at least 32 bytes")
	}
	derive := func(label string) []byte {
		out := make([]byte, 32)
		_, _ = io.ReadFull(hkdf.New(sha256.New, root, nil, []byte(label)), out)
		return out
	}
	block, err := aes.NewCipher(derive("securestor/mfa/totp-secret/v1"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keys{aead: aead, challenge: derive("securestor/mfa/challenge/v1")}, nil
}

// RootKey reads MFA_SECRET_KEY (base64, 32 bytes or more). Without it the key
// is derived from fallback (the JWT secret), which ties MFA enrollment to that
// secret: rotating it would require users to enroll again. derived reports
// that case so the server can warn.
func RootKey(configured, fallback string) (key []byte, derived bool, err error) {
	if configured = strings.TrimSpace(configured); configured != "" {
		key, err := base64.StdEncoding.DecodeString(configured)
		if err != nil || len(key) < 32 {
			return nil, false, errors.New("MFA_SECRET_KEY must be at least 32 bytes, base64-encoded (openssl rand -base64 32)")
		}
		return key, false, nil
	}
	if len(fallback) < 16 {
		return nil, false, errors.New("MFA_SECRET_KEY is not set and the JWT secret is too short to derive one")
	}
	sum := sha256.Sum256([]byte("securestor/mfa/root-from-jwt/v1|" + fallback))
	return sum[:], true, nil
}

// seal encrypts a TOTP secret, bound to the user it belongs to.
func (k *Keys) seal(secret string, userID uuid.UUID) (string, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := k.aead.Seal(nonce, nonce, []byte(secret), userID[:])
	return "v1:" + base64.StdEncoding.EncodeToString(out), nil
}

func (k *Keys) open(sealed string, userID uuid.UUID) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, "v1:"))
	if err != nil || !strings.HasPrefix(sealed, "v1:") || len(raw) < k.aead.NonceSize() {
		return "", errors.New("mfa: unreadable secret")
	}
	n := k.aead.NonceSize()
	plain, err := k.aead.Open(nil, raw[:n], raw[n:], userID[:])
	if err != nil {
		return "", errors.New("mfa: unreadable secret")
	}
	return string(plain), nil
}

// Challenge purposes.
const (
	// PurposeVerify: the password was right; a code finishes sign-in.
	PurposeVerify = "verify"
	// PurposeEnroll: the password was right, but policy requires two-step
	// verification the user has not set up yet. The token allows enrollment
	// only.
	PurposeEnroll = "enroll"
)

// ChallengeTTL is how long a challenge token is valid.
const ChallengeTTL = 5 * time.Minute

// Challenge is what a challenge token carries.
type Challenge struct {
	UserID   uuid.UUID `json:"u"`
	TenantID uuid.UUID `json:"t"`
	Purpose  string    `json:"p"`
	Expires  int64     `json:"e"`
}

// IssueChallenge signs a challenge token. It is stateless (any replica can
// check it), short-lived, and useful only for the second step: sessions never
// accept it.
func (k *Keys) IssueChallenge(c Challenge, now time.Time) (string, error) {
	c.Expires = now.Add(ChallengeTTL).Unix()
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, k.challenge)
	mac.Write(body)
	return "mfa." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// ErrChallenge is returned for a bad or expired challenge token.
var ErrChallenge = errors.New("the sign-in step has expired; sign in again")

// CheckChallenge verifies a challenge token for purpose.
func (k *Keys) CheckChallenge(token, purpose string, now time.Time) (*Challenge, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "mfa" {
		return nil, ErrChallenge
	}
	body, err1 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err2 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return nil, ErrChallenge
	}
	mac := hmac.New(sha256.New, k.challenge)
	mac.Write(body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, ErrChallenge
	}
	var c Challenge
	if err := json.Unmarshal(body, &c); err != nil || c.Purpose != purpose || now.Unix() > c.Expires {
		return nil, ErrChallenge
	}
	return &c, nil
}

// recoveryCode returns a random recovery code: 10 base32 characters
// (50 bits) grouped as xxxxx-xxxxx.
func recoveryCode() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	s := strings.ToLower(b32.EncodeToString(raw[:]))[:10]
	return s[:5] + "-" + s[5:], nil
}

// hashRecovery hashes a recovery code for storage. Codes carry 50 random
// bits and are single-use, so a fast keyed hash is enough (no password KDF).
func (k *Keys) hashRecovery(userID uuid.UUID, code string) string {
	code = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
	mac := hmac.New(sha256.New, k.challenge)
	mac.Write(userID[:])
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(code)))
	mac.Write(n[:])
	mac.Write([]byte(code))
	return fmt.Sprintf("%x", mac.Sum(nil))
}
