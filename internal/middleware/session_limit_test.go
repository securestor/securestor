package middleware

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/tenantpolicy"
)

// The identity provider's session timeout can shorten a session, not extend it.
func TestGenerateTokenWithin(t *testing.T) {
	old := tenantPolicyFor
	tenantPolicyFor = func(context.Context, uuid.UUID) (tenantpolicy.Policy, error) {
		return tenantpolicy.Policy{SessionMax: 8 * time.Hour}, nil
	}
	t.Cleanup(func() { tenantPolicyFor = old })
	a := &JWTAuth{jwtSecret: []byte("a-secret-of-this-test-that-is-long-enough")}
	for limit, want := range map[time.Duration]time.Duration{0: 8 * time.Hour, time.Hour: time.Hour, 12 * time.Hour: 8 * time.Hour, -time.Hour: 8 * time.Hour} {
		token, err := a.GenerateTokenWithin(limit, uuid.New(), uuid.New(), "sam", "", false)
		if err != nil {
			t.Fatal(err)
		}
		exp, _ := TokenExpiry(token)
		if got := time.Until(exp); got > want || got < want-time.Minute {
			t.Errorf("limit %v: session lasts %v, want %v", limit, got, want)
		}
	}
}
