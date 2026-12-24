package middleware

import (
	"context"
	"errors"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func testSessions(version int64, active bool, revoked map[string]bool, fail error) *Sessions {
	s := NewSessions(nil)
	s.loadVersion = func(context.Context, uuid.UUID) (int64, bool, error) { return version, active, fail }
	s.loadRevoked = func(_ context.Context, jti string) (bool, error) { return revoked[jti], fail }
	return s
}

func claimsFor(user uuid.UUID, jti string, sv int64) *AuthClaims {
	return &AuthClaims{UserID: user.String(), SessionVersion: sv, RegisteredClaims: jwt.RegisteredClaims{ID: jti}}
}

func TestSessionsCheck(t *testing.T) {
	user := uuid.New()
	ctx := context.Background()
	if err := testSessions(3, true, nil, nil).Check(ctx, claimsFor(user, "a", 3)); err != nil {
		t.Fatalf("current session refused: %v", err)
	}
	cases := map[string]*Sessions{
		"logged out (jti revoked)":       testSessions(3, true, map[string]bool{"a": true}, nil),
		"signed out everywhere (old sv)": testSessions(4, true, nil, nil),
		"deactivated user":               testSessions(3, false, nil, nil),
	}
	for name, s := range cases {
		if err := s.Check(ctx, claimsFor(user, "a", 3)); !errors.Is(err, ErrSessionRevoked) {
			t.Errorf("%s: err = %v, want ErrSessionRevoked", name, err)
		}
	}
	if err := testSessions(0, true, nil, nil).Check(ctx, claimsFor(user, "", 0)); !errors.Is(err, ErrSessionRevoked) {
		t.Error("tokens without an ID (issued before sessions were tracked) must be refused")
	}
	if err := testSessions(0, true, nil, errors.New("db down")).Check(ctx, claimsFor(user, "a", 0)); err == nil || errors.Is(err, ErrSessionRevoked) {
		t.Error("a lookup failure must fail closed with its own error")
	}
}

func TestTokensAreRevocableEndToEnd(t *testing.T) {
	user := uuid.New()
	s := testSessions(0, true, map[string]bool{}, nil)
	SetSessions(s)
	defer SetSessions(nil)
	auth := &JWTAuth{jwtSecret: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := auth.GenerateToken(user, uuid.New(), "u", "u@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ValidateToken(tok)
	if err != nil {
		t.Fatalf("fresh token refused: %v", err)
	}
	if claims.ID == "" {
		t.Fatal("token has no ID")
	}
	// Logout: the store marks the jti revoked (bypassing the database here)
	s.revoked[claims.ID] = cachedRevocation{revoked: true}
	if _, err := auth.ValidateToken(tok); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("logged-out token accepted: %v", err)
	}
}
