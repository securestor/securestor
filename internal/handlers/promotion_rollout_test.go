package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/promotion"
)

// Only administrators connect a stage to devices; others may still change the rest of
// such a lifecycle. An administrator's API key needs an administration scope for it.
func TestOnlyAdministratorsConnectAStageToDevices(t *testing.T) {
	gin.SetMode(gin.TestMode)
	input := func(channel string, percentage int) promotion.LifecycleInput {
		return promotion.LifecycleInput{Name: "fw", Stages: []promotion.StageInput{{Name: "beta", OTAChannel: channel, OTAStartPercentage: percentage}}}
	}
	current := &promotion.Lifecycle{Stages: []promotion.Stage{{Name: "beta", OTAChannel: "beta", OTAStartPercentage: 5}}}
	for _, tc := range []struct {
		name string
		role string
		key  string // ceiling of the API key; empty: signed in
		in   promotion.LifecycleInput
		cur  *promotion.Lifecycle
		want bool
	}{
		{"new channel", "artifact_admin", "", input("beta", 5), nil, false},
		{"new channel, administrator", "admin", "", input("beta", 5), nil, true},
		{"new channel, administrator's upload key", "admin", "write", input("beta", 5), nil, false},
		{"new channel, administration key", "admin", "admin", input("beta", 5), nil, true},
		{"larger share", "artifact_admin", "", input("beta", 50), current, false},
		{"other channel", "artifact_admin", "", input("stable", 5), current, false},
		{"unchanged", "artifact_admin", "", input("beta", 5), current, true},
		{"disconnected", "artifact_admin", "", input("", 0), current, true},
	} {
		guard := middleware.NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (middleware.Account, bool, error) {
			return middleware.Account{Active: true, Roles: []string{tc.role}}, true, nil
		})
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.New())
			c.Set("tenant_id", uuid.New())
			if tc.key != "" {
				c.Set(middleware.ContextAPIKeyCeiling, tc.key)
			}
		}, guard.Handler())
		r.PUT("/api/v1/lifecycles/:lifecycle", func(c *gin.Context) {
			if mayStartRollouts(c, tc.in, tc.cur) {
				c.Status(http.StatusNoContent)
			}
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/lifecycles/fw", nil))
		want := http.StatusForbidden
		if tc.want {
			want = http.StatusNoContent
		}
		if w.Code != want {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body)
		}
	}
}

// Overriding and approving as an administrator takes more than the upload key of one.
func TestUploadKeyIsNoPromotionAdministrator(t *testing.T) {
	gin.SetMode(gin.TestMode)
	guard := middleware.NewAccessGuardWithLookup(func(context.Context, uuid.UUID, uuid.UUID) (middleware.Account, bool, error) {
		return middleware.Account{Active: true, Roles: []string{"admin"}}, true, nil
	})
	for key, admin := range map[string]bool{"": true, "admin": true, "write": false} {
		var got promotion.Actor
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("user_id", uuid.New())
			c.Set("tenant_id", uuid.New())
			if key != "" {
				c.Set(middleware.ContextAPIKeyCeiling, key)
			}
		}, guard.Handler())
		r.POST("/api/v1/builds/:build_id/promote", func(c *gin.Context) { got = promotionActor(c) })
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/v1/builds/1/promote", nil))
		if got.UserID == uuid.Nil || got.Admin != admin || !got.Manager {
			t.Errorf("%q key: %+v", key, got)
		}
	}
}
