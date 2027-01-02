package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/zones"
)

// Without the plan, existing targets can stay or go, but none can be added.
func TestIntegrationZoneTargetsPlan(t *testing.T) {
	db := sbomTestDB(t)
	dir := t.TempDir()
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	m := &zones.Manager{DB: db, NodeID: uuid.New(), Default: blobs, DiskDir: dir}
	blobs.SetRouter(m)
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	one, two := uuid.New(), uuid.New()
	t.Cleanup(func() {
		db.Exec(`DELETE FROM storage_zone_targets WHERE target_id IN ($1, $2)`, one, two)
		db.Exec(`DELETE FROM storage_zones WHERE zone_id IN ($1, $2)`, one, two)
		db.Exec(`DELETE FROM storage_servers WHERE node_id = $1`, m.NodeID)
	})
	for i, id := range []uuid.UUID{one, two} {
		if _, err := db.Exec(`INSERT INTO storage_zones (zone_id, name, kind, settings) VALUES ($1, $2::text, 'folder', jsonb_build_object('folder', $2::text))`, id, fmt.Sprintf("plan test %d %s", i, id)); err != nil {
			t.Fatal(err)
		}
	}

	gin.SetMode(gin.TestMode)
	call := func(lic *license.Manager, method, path, body string) *httptest.ResponseRecorder {
		r := gin.New()
		NewPlatformHandler(nil, lic, nil, nil, nil, PlatformSources{Zones: m}).RegisterRoutes(r.Group(""))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w
	}
	community := license.NewManagerWithOffline(db, filepath.Join(t.TempDir(), "none.json"))
	targets := func(lic *license.Manager, want int, ids ...uuid.UUID) *httptest.ResponseRecorder {
		t.Helper()
		list := []string{}
		for _, id := range ids {
			list = append(list, `"`+id.String()+`"`)
		}
		w := call(lic, http.MethodPut, "/platform/storage/zones/"+zones.DefaultID.String()+"/targets", `{"targets":[`+strings.Join(list, ",")+`]}`)
		if w.Code != want {
			t.Fatalf("%v: got %d %s, want %d", ids, w.Code, w.Body, want)
		}
		return w
	}

	if w := targets(community, 403, one); !strings.Contains(w.Body.String(), "feature_not_licensed") {
		t.Fatal(w.Body)
	}
	targets(nil, 204, one, two) // nil: no licensing, all features
	targets(community, 204, one, two)
	targets(community, 204, one)
	targets(community, 403, one, two)
	targets(community, 204)

	main := "/platform/storage/zones/" + one.String() + "/make-main"
	if w := call(community, http.MethodPost, main, `{"from":"`+zones.DefaultID.String()+`","copy_back":true}`); w.Code != 403 {
		t.Errorf("copying back without the plan: %d %s", w.Code, w.Body)
	}
	for path, body := range map[string]string{
		"PUT /platform/storage/zones/" + one.String() + "/targets":  `{}`,
		"PUT /platform/storage/zones/x/targets":                     `{"targets":[]}`,
		"PUT /platform/storage/zones/" + one.String() + "/targets ": `{"targets":["` + one.String() + `"]}`, // itself
		"GET " + main:  "",
		"POST " + main: `{}`,
		"POST /platform/storage/nodes/" + uuid.NewString() + "/convert": `{"name":"` + strings.Repeat("x", 101) + `"}`,
	} {
		method, url, _ := strings.Cut(path, " ")
		if w := call(nil, method, strings.TrimSpace(url), body); w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s %s: %d %s", path, body, w.Code, w.Body)
		}
	}
}
