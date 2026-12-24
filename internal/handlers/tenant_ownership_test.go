package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestCallerMayAccessTenant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	own, other := uuid.New(), uuid.New()
	ctx := func(vals map[string]interface{}) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		for k, v := range vals {
			c.Set(k, v)
		}
		return c
	}
	if !callerMayAccessTenant(ctx(map[string]interface{}{"tenant_id": own}), own) {
		t.Fatal("own tenant denied")
	}
	if callerMayAccessTenant(ctx(map[string]interface{}{"tenant_id": own}), other) {
		t.Fatal("other tenant allowed")
	}
	if callerMayAccessTenant(ctx(nil), uuid.Nil) {
		t.Fatal("anonymous allowed for nil tenant")
	}
	if !callerMayAccessTenant(ctx(map[string]interface{}{"tenant_id": own, "is_super_admin": true}), other) {
		t.Fatal("super admin denied")
	}
}
