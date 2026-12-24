package mfa

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// RFC 6238 Appendix B (SHA-1 seed), last six digits of each 8-digit vector.
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		got, err := CodeAt(secret, time.Unix(unix, 0))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("t=%d: code %s, want %s", unix, got, want)
		}
	}
}

func TestValidateAcceptsSkewAndRefusesReplay(t *testing.T) {
	secret, _ := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	prev, _ := CodeAt(secret, now.Add(-Period))
	cur, _ := CodeAt(secret, now)
	old, _ := CodeAt(secret, now.Add(-3*Period))

	step, ok := Validate(secret, prev, now, 0)
	if !ok || step != Step(now)-1 {
		t.Fatalf("previous step refused (drift tolerance): ok=%v", ok)
	}
	if _, ok := Validate(secret, old, now, 0); ok {
		t.Fatal("code three steps old accepted")
	}
	step, ok = Validate(secret, cur, now, 0)
	if !ok {
		t.Fatal("current code refused")
	}
	if _, ok := Validate(secret, cur, now, step); ok {
		t.Fatal("the same code was accepted twice (replay)")
	}
	if _, ok := Validate(secret, prev, now, step); ok {
		t.Fatal("an older code was accepted after a newer one")
	}
	if _, ok := Validate(secret, "12345", now, 0); ok {
		t.Fatal("short code accepted")
	}
	spaced := cur[:3] + " " + cur[3:]
	if _, ok := Validate(secret, spaced, now, 0); !ok {
		t.Fatal("code typed with a space refused")
	}
}

func TestKeyURI(t *testing.T) {
	uri := KeyURI("SecureStor", "alice@example.com", "JBSWY3DPEHPK3PXP")
	for _, want := range []string{"otpauth://totp/SecureStor:alice@example.com?", "secret=JBSWY3DPEHPK3PXP", "issuer=SecureStor", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Errorf("%s missing %q", uri, want)
		}
	}
}

func testKeys(t *testing.T) *Keys {
	t.Helper()
	k, err := NewKeys([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealedSecretIsBoundToItsUser(t *testing.T) {
	k := testKeys(t)
	alice, bob := uuid.New(), uuid.New()
	sealed, err := k.seal("JBSWY3DPEHPK3PXP", alice)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "JBSWY3DPEHPK3PXP") {
		t.Fatal("secret stored in clear")
	}
	if got, err := k.open(sealed, alice); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := k.open(sealed, bob); err == nil {
		t.Fatal("alice's secret opened as bob's (copied row)")
	}
}

func TestChallengeTokens(t *testing.T) {
	k := testKeys(t)
	now := time.Unix(1_800_000_000, 0)
	c := Challenge{UserID: uuid.New(), TenantID: uuid.New(), Purpose: PurposeVerify}
	tok, err := k.IssueChallenge(c, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.CheckChallenge(tok, PurposeVerify, now.Add(time.Minute))
	if err != nil || got.UserID != c.UserID {
		t.Fatalf("valid token refused: %v", err)
	}
	if _, err := k.CheckChallenge(tok, PurposeEnroll, now); err == nil {
		t.Fatal("verify token accepted for enrollment")
	}
	if _, err := k.CheckChallenge(tok, PurposeVerify, now.Add(ChallengeTTL+time.Second)); err == nil {
		t.Fatal("expired token accepted")
	}
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + parts[1] + "x." + parts[2]
	if _, err := k.CheckChallenge(forged, PurposeVerify, now); err == nil {
		t.Fatal("tampered token accepted")
	}
	other, _ := NewKeys([]byte(strings.Repeat("z", 32)))
	if _, err := other.CheckChallenge(tok, PurposeVerify, now); err == nil {
		t.Fatal("token accepted with another key")
	}
}

func TestRecoveryCodes(t *testing.T) {
	k := testKeys(t)
	u := uuid.New()
	code, err := recoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 11 || code[5] != '-' || !looksLikeRecoveryCode(code) {
		t.Fatalf("unexpected code format %q", code)
	}
	if k.hashRecovery(u, code) != k.hashRecovery(u, strings.ToUpper(strings.ReplaceAll(code, "-", ""))) {
		t.Fatal("code typed without dash or in capitals does not match")
	}
	if k.hashRecovery(u, code) == k.hashRecovery(uuid.New(), code) {
		t.Fatal("recovery hash is not bound to the user")
	}
	if looksLikeRecoveryCode("123456") {
		t.Fatal("TOTP code taken for a recovery code")
	}
}

func TestPolicy(t *testing.T) {
	if Stricter(PolicyAdmins, PolicyOff) != PolicyAdmins || Stricter(PolicyOff, PolicyAll) != PolicyAll {
		t.Fatal("Stricter is wrong")
	}
	if !PolicyAdmins.Applies(true) || PolicyAdmins.Applies(false) || !PolicyAll.Applies(false) || PolicyOff.Applies(true) {
		t.Fatal("Applies is wrong")
	}
	if _, err := ParsePolicy("sometimes"); err == nil {
		t.Fatal("bad policy accepted")
	}
	s := &Service{Floor: PolicyAdmins}
	if err := s.SetTenantPolicy(nil, uuid.New(), PolicyOff); err != ErrBelowFloor {
		t.Fatalf("tenant went below the platform floor: %v", err)
	}
}

func TestRootKey(t *testing.T) {
	if _, _, err := RootKey("short", ""); err == nil {
		t.Fatal("short MFA_SECRET_KEY accepted")
	}
	k1, derived, err := RootKey("", "a-long-enough-jwt-secret-value")
	if err != nil || !derived || len(k1) != 32 {
		t.Fatalf("derived key: %v %v", derived, err)
	}
	k2, _, _ := RootKey("", "a-long-enough-jwt-secret-value")
	if string(k1) != string(k2) {
		t.Fatal("derived key is not stable")
	}
}
