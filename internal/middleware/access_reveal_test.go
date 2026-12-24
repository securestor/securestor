package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// Who sees secret property values: contributors, not readers or auditors,
// and not through a read-only API key.
func TestMayContribute(t *testing.T) {
	for _, tc := range []struct {
		role, ceiling string
		want          bool
	}{
		{"viewer", "", false}, {"auditor", "", false}, {"", "", false},
		{"developer", "", true}, {"artifact_admin", "", true}, {"security_admin", "", true}, {"admin", "", true},
		{"developer", ceilingWrite, true}, {"developer", ceilingRead, false}, {"admin", ceilingRead, false},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Set(ContextAccessLevel, grantedLevel(Account{Active: true, Roles: []string{tc.role}}))
		if tc.ceiling != "" {
			c.Set(ContextAPIKeyCeiling, tc.ceiling)
		}
		if got := MayContribute(c); got != tc.want {
			t.Errorf("%q with key %q: %v", tc.role, tc.ceiling, got)
		}
	}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	if MayContribute(c) {
		t.Error("allowed without a guard")
	}
}
