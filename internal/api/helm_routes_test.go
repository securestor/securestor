package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// Every Helm address reaches the right handler and repository, also for a
// repository named like a part of the short addresses ("charts", "api").
func TestHelmRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var route, repo, file string
	r := gin.New()
	g := r.Group("/helm", func(c *gin.Context) {
		route, repo, file = c.FullPath(), helmRepoName(c), c.Param("filename")
		c.AbortWithStatus(http.StatusNoContent)
	})
	(&HelmHandler{}).RegisterRoutes(g)

	for _, tc := range []struct{ method, path, route, repo, file string }{
		{"GET", "/helm/index.yaml", "/helm/index.yaml", "default", ""},
		{"GET", "/helm/charts/app-1.0.0.tgz", "/helm/charts/:filename", "default", "app-1.0.0.tgz"},
		{"GET", "/helm/charts/ingress-nginx-4.0.0.tgz", "/helm/charts/:filename", "default", "ingress-nginx-4.0.0.tgz"},
		{"GET", "/helm/charts/charts-1.0.0.tgz", "/helm/charts/:filename", "default", "charts-1.0.0.tgz"},
		{"POST", "/helm/api/charts", "/helm/api/charts", "default", ""},

		{"GET", "/helm/mine/index.yaml", "/helm/:repo/index.yaml", "mine", ""},
		{"GET", "/helm/mine/charts/app-1.0.0.tgz", "/helm/:repo/charts/:filename", "mine", "app-1.0.0.tgz"},
		{"POST", "/helm/mine/api/charts", "/helm/:repo/api/charts", "mine", ""},
		{"GET", "/helm/charts-dev/index.yaml", "/helm/:repo/index.yaml", "charts-dev", ""},
		{"GET", "/helm/charts-dev/charts/app-1.0.0.tgz", "/helm/:repo/charts/:filename", "charts-dev", "app-1.0.0.tgz"},

		{"GET", "/helm/charts/index.yaml", "/helm/charts/index.yaml", "charts", ""},
		{"GET", "/helm/charts/charts/app-1.0.0.tgz", "/helm/charts/charts/:filename", "charts", "app-1.0.0.tgz"},
		{"POST", "/helm/charts/api/charts", "/helm/:repo/api/charts", "charts", ""},

		{"GET", "/helm/api/index.yaml", "/helm/:repo/index.yaml", "api", ""},
		{"GET", "/helm/api/charts/app-1.0.0.tgz", "/helm/:repo/charts/:filename", "api", "app-1.0.0.tgz"},
		{"POST", "/helm/api/api/charts", "/helm/:repo/api/charts", "api", ""},
	} {
		route, repo, file = "", "", ""
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusNoContent || route != tc.route || repo != tc.repo || file != tc.file {
			t.Errorf("%s %s: %d route %q repository %q file %q", tc.method, tc.path, w.Code, route, repo, file)
		}
	}
}
