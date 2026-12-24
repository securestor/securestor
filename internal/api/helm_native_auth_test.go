package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/registry"
)

type fakeAuth struct{ p *registry.Principal }

func (f fakeAuth) Authenticate(r *http.Request) (*registry.Principal, error) {
	if r.Header.Get("Authorization") == "" {
		return nil, registry.ErrNoCredentials
	}
	if f.p == nil {
		return nil, registry.ErrBadCredentials
	}
	return f.p, nil
}

func helmStatus(t *testing.T, auth registry.Authenticator, status string, method, auth_ string) int {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/helm")
	g.Use(helmNativeAuth(auth, func(context.Context, uuid.UUID) (string, error) { return status, nil }, nil))
	g.Handle(method, "/:repo/index.yaml", func(c *gin.Context) {
		if _, ok := c.Get("tenant_id"); !ok {
			t.Error("tenant not set")
		}
		c.Status(http.StatusOK)
	})
	req := httptest.NewRequest(method, "/helm/charts/index.yaml", nil)
	if auth_ != "" {
		req.Header.Set("Authorization", auth_)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

func TestHelmNativeAuth(t *testing.T) {
	reader := &registry.Principal{UserID: uuid.New(), TenantID: uuid.New()}
	writer := &registry.Principal{UserID: uuid.New(), TenantID: uuid.New(), RoleMayWrite: true}
	basic := "Basic dTpw"
	cases := []struct {
		name   string
		p      *registry.Principal
		status string
		method string
		auth   string
		want   int
	}{
		{"no credentials asks for Basic", reader, "active", "GET", "", 401},
		{"bad credentials", nil, "active", "GET", basic, 401},
		{"read with Basic", reader, "active", "GET", basic, 200},
		{"viewer cannot push", reader, "active", "POST", basic, 403},
		{"developer can push", writer, "active", "POST", basic, 200},
		{"suspended tenant", reader, "suspended", "GET", basic, 403},
		{"pending deletion is read-only", writer, "pending_deletion", "POST", basic, 403},
	}
	for _, tc := range cases {
		if got := helmStatus(t, fakeAuth{tc.p}, tc.status, tc.method, tc.auth); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}
