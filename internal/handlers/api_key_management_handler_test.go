package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/service"
)

// A user who is not an administrator sees, and may revoke, only their own keys.
func TestMayManageKeyOwnKeysOnly(t *testing.T) {
	gin.SetMode(gin.TestMode)
	owner, other := uuid.New(), uuid.New()
	key := &service.APIKey{UserID: owner}

	for _, tc := range []struct {
		name   string
		caller any
		want   bool
	}{
		{"owner", owner, true},
		{"another user", other, false},
		{"no user in context", nil, false},
		{"user ID of the wrong type", owner.String(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			if tc.caller != nil {
				c.Set("user_id", tc.caller)
			}
			if got := mayManageKey(c, key); got != tc.want {
				t.Fatalf("mayManageKey = %v, want %v", got, tc.want)
			}
		})
	}
}

// A caller without write access (a viewer) is told which scope is refused and why.
func TestScopeRefusalExplainsReadOnlyRoles(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())

	for _, scope := range []string{"artifacts:read", "read"} {
		if got := scopeRefusal(c, scope); got != "" {
			t.Fatalf("scope %q refused: %q", scope, got)
		}
	}
	if got := scopeRefusal(c, "artifacts:write"); !strings.Contains(got, "read-only keys") || !strings.Contains(got, `"artifacts:write"`) {
		t.Fatalf("write scope message = %q", got)
	}
	for _, scope := range []string{"admin", "admin:all"} {
		if got := scopeRefusal(c, scope); !strings.Contains(got, "Only administrators") {
			t.Fatalf("%s scope message = %q", scope, got)
		}
	}
	if scope, ok := scopesAllowedFor(c, []string{"artifacts:read", "artifacts:write"}); ok || scope != "artifacts:write" {
		t.Fatalf("scopesAllowedFor = %q, %v", scope, ok)
	}
}
