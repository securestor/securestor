package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/ciauth"
)

func TestCITokenEndpointHidesTenants(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &CITrustHandler{tenantOf: func(context.Context, string) (uuid.UUID, error) { return uuid.Nil, errors.New("no rows") }}
	r := gin.New()
	h.RegisterPublicRoutes(r.Group("/api/v1"))
	for body, want := range map[string]int{
		`{"tenant":"nope","token":"x.y.z"}`: http.StatusUnauthorized,
		`{"tenant":"","token":"x.y.z"}`:     http.StatusBadRequest,
		`not json`:                          http.StatusBadRequest,
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("POST", "/api/v1/ci/token", strings.NewReader(body)))
		if w.Code != want {
			t.Errorf("%s: %d", body, w.Code)
		}
		if w.Code == http.StatusUnauthorized && !strings.Contains(w.Body.String(), ciauth.ErrRejected.Error()) {
			t.Errorf("an unknown tenant must look like a rejected token: %s", w.Body)
		}
	}
}

func TestRespondBuildError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for err, want := range map[error]int{
		fmt.Errorf("%w: name", builds.ErrInvalid):     400,
		fmt.Errorf("%w: gone", builds.ErrNotFound):    404,
		fmt.Errorf("%w: theirs", builds.ErrForbidden): 403,
		fmt.Errorf("%w: done", builds.ErrConflict):    409,
		errors.New("pq: connection refused"):          500,
	} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/", nil)
		respondBuildError(c, err)
		if w.Code != want {
			t.Errorf("%v: %d", err, w.Code)
		}
		if want == 500 && strings.Contains(w.Body.String(), "pq:") {
			t.Errorf("internal error leaked: %s", w.Body)
		}
	}
}
