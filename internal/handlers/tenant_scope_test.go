package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func TestRequestTenantID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tenant := uuid.New()
	other := uuid.New()

	tests := []struct {
		name     string
		ctx      interface{}
		query    string
		wantCode int
		wantID   string
	}{
		{"no tenant context", nil, "", http.StatusUnauthorized, ""},
		{"wrong context type", "not-a-uuid", "", http.StatusInternalServerError, ""},
		{"context only", tenant, "", http.StatusOK, tenant.String()},
		{"matching query", tenant, "?tenant_id=" + tenant.String(), http.StatusOK, tenant.String()},
		{"other tenant in query", tenant, "?tenant_id=" + other.String(), http.StatusForbidden, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/x"+tt.query, nil)
			if tt.ctx != nil {
				c.Set("tenant_id", tt.ctx)
			}
			id, ok := requestTenantID(c)
			if tt.wantCode == http.StatusOK {
				if !ok || id != tt.wantID {
					t.Fatalf("got (%q,%v), want (%q,true)", id, ok, tt.wantID)
				}
				return
			}
			if ok || w.Code != tt.wantCode {
				t.Fatalf("got ok=%v code=%d, want code %d", ok, w.Code, tt.wantCode)
			}
		})
	}
}
