package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestIsReadOnlyRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		method string
		want   bool
	}{
		{method: http.MethodGet, want: true},
		{method: http.MethodHead, want: true},
		{method: http.MethodOptions, want: true},
		{method: http.MethodPost, want: false},
		{method: http.MethodPut, want: false},
		{method: http.MethodPatch, want: false},
		{method: http.MethodDelete, want: false},
	} {
		t.Run(tc.method, func(t *testing.T) {
			request := httptest.NewRequest(tc.method, "/", nil)
			context, _ := gin.CreateTestContext(httptest.NewRecorder())
			context.Request = request
			if got := isReadOnlyRequest(context); got != tc.want {
				t.Fatalf("isReadOnlyRequest(%s) = %v, want %v", tc.method, got, tc.want)
			}
		})
	}
}

func TestLicenseLifecycleExceptions(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/api/v1/license/activate", true},
		{"/api/v1/license/export", true},
		{"/api/v1/license/preview", true},
		{"/api/v1/license", true}, // removing a license that ran out
		{"/api/v1/advisories/publication", true}, // taking public pages offline
		{"/api/v1/advisories/publication/key", false},
		{"/api/v1/platform/administrators/123", false},
		{"/api/v1/license/features/sso/check", true},
		{"/api/v1/license/notifications/123/dismiss", false},
		{"/api/v1/artifacts", false},
	} {
		t.Run(tc.path, func(t *testing.T) {
			if got := isLicenseLifecycleException(tc.path); got != tc.want {
				t.Fatalf("isLicenseLifecycleException(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}
