package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

type fakeToolSource struct{ tools []scanner.ToolInfo }

func (f fakeToolSource) Tools() []scanner.ToolInfo { return f.tools }
func (f fakeToolSource) Tool(id string) (scanner.ToolInfo, bool) {
	for _, t := range f.tools {
		if t.ID == id {
			return t, true
		}
	}
	return scanner.ToolInfo{}, false
}
func (fakeToolSource) CheckTool(context.Context, scanner.ToolInfo) (string, []scanner.ToolCheck) {
	return scanner.ToolHealthy, []scanner.ToolCheck{{Name: "syft starts", Passed: true}}
}

type fakeUsage struct{}

func (fakeUsage) ScannerUsageSince(context.Context, uuid.UUID, time.Time, time.Time) (map[string]repository.ScannerUsage, error) {
	return map[string]repository.ScannerUsage{"Syft/Grype": {Scans: 7, ScansDay: 2, LastUsage: time.Now()}}, nil
}

func (fakeUsage) ScanTotalsSince(context.Context, uuid.UUID, time.Time, time.Time) (repository.ScanTotals, error) {
	return repository.ScanTotals{Scans: 9, ScansDay: 3}, nil
}

func TestSecurityToolsRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &SecurityToolsHandler{usage: fakeUsage{},
		tools: fakeToolSource{[]scanner.ToolInfo{{ID: "syft-grype", Name: "Syft/Grype", Status: scanner.ToolHealthy}, {ID: "bandit", Name: "Bandit"}}},
		settings: func() []SettingGroup {
			return []SettingGroup{{Title: "Scan queue", Items: []Setting{{Label: "Scans at once", Value: "4", Key: "SCAN_WORKERS"}}}}
		}}
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("tenant_id", uuid.New()) })
	h.RegisterRoutes(r.Group(""))
	call := func(method, path string, want int) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, http.NoBody))
		if w.Code != want {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, w.Code, want, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}

	list := call("GET", "/security-tools", 200)
	tools := list["tools"].([]any)
	if usage := tools[0].(map[string]any)["usage"].(map[string]any); len(tools) != 2 || usage["scans_30d"] != 7.0 || usage["last_used"] == nil {
		t.Errorf("used tool: %v", tools)
	}
	if usage := tools[1].(map[string]any)["usage"].(map[string]any); usage["scans_30d"] != 0.0 || usage["last_used"] != nil {
		t.Errorf("unused tool: %v", usage)
	}
	if summary := list["summary"].(map[string]any); summary["scans_24h"] != 3.0 || summary["avg_scan_seconds"] != nil {
		t.Errorf("summary: %v", summary)
	}
	call("GET", "/security-tools/syft-grype", 200)
	call("GET", "/security-tools/none", 404)
	if groups := call("GET", "/security-tools/settings", 200)["groups"].([]any); len(groups) != 1 {
		t.Errorf("settings: %v", groups)
	}
	if check := call("POST", "/security-tools/syft-grype/health-check", 200); check["status"] != "healthy" || check["checked_at"] == nil {
		t.Errorf("health check: %v", check)
	}
	h.checking.Lock()
	call("POST", "/security-tools/syft-grype/health-check", 429)
	h.checking.Unlock()
	// These used to answer "success" without doing anything.
	for _, gone := range []string{"/security-tools/syft-grype/disable", "/security-tools/install"} {
		call("POST", gone, 404)
	}
}
