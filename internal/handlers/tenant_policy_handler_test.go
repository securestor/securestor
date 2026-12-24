package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/tenantpolicy"
)

// fakePolicyStore keeps one tenant's values in memory and applies a change
// the way tenantpolicy.Service does: version check, validation, Check, save.
type fakePolicyStore struct {
	version int64
	values  map[string]interface{}
	history []tenantpolicy.HistoryEntry
	last    tenantpolicy.Change
}

func (f *fakePolicyStore) doc(id uuid.UUID) *tenantpolicy.Document {
	vals := map[string]interface{}{}
	for _, d := range tenantpolicy.Schema {
		if v, ok := f.values[d.Key]; ok {
			vals[d.Key] = v
		} else {
			vals[d.Key], _ = d.Normalize(d.Default)
		}
	}
	return &tenantpolicy.Document{TenantID: id, Version: f.version, UpdatedAt: time.Unix(0, 0), Values: vals, Overridden: []string{}}
}

func (f *fakePolicyStore) Get(_ context.Context, id uuid.UUID) (*tenantpolicy.Document, error) {
	return f.doc(id), nil
}

func (f *fakePolicyStore) Patch(_ context.Context, id uuid.UUID, expected int64, patch map[string]interface{}, ch tenantpolicy.Change) (*tenantpolicy.Document, error) {
	f.last = ch
	if expected != f.version {
		return nil, &tenantpolicy.ConflictError{Current: f.version}
	}
	next := map[string]interface{}{}
	for k, v := range f.values {
		next[k] = v
	}
	for k, raw := range patch {
		d, ok := tenantpolicy.Lookup(k)
		if !ok {
			return nil, &tenantpolicy.InvalidError{Messages: []string{"unknown setting " + k}}
		}
		n, err := d.Normalize(raw)
		if err != nil {
			return nil, &tenantpolicy.InvalidError{Messages: []string{err.Error()}}
		}
		next[k] = n
	}
	if ch.Check != nil {
		if err := ch.Check(tenantpolicy.FromValues(next)); err != nil {
			return nil, &tenantpolicy.InvalidError{Messages: []string{err.Error()}}
		}
	}
	if ch.DryRun {
		return f.doc(id), nil
	}
	f.values = next
	f.version++
	return f.doc(id), nil
}

func (f *fakePolicyStore) Restore(context.Context, uuid.UUID, int64, int64, tenantpolicy.Change) (*tenantpolicy.Document, error) {
	return nil, tenantpolicy.ErrHistoryNotFound
}

func (f *fakePolicyStore) History(_ context.Context, _ uuid.UUID, limit int, before int64) ([]tenantpolicy.HistoryEntry, error) {
	var out []tenantpolicy.HistoryEntry
	for _, e := range f.history {
		if (before == 0 || e.ID < before) && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, nil
}

func policyRouter(store *fakePolicyStore, tenant uuid.UUID, superAdmin bool) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("tenant_id", tenant)
		c.Set("user_id", uuid.New())
		c.Set("is_super_admin", superAdmin)
		c.Next()
	})
	NewTenantPolicyHandler(store).RegisterRoutes(r.Group("/api/v1"))
	return r
}

func send(r http.Handler, method, path, ifMatch string, body interface{}) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.RemoteAddr = "198.51.100.7:4000"
	req.Header.Set("Content-Type", "application/json")
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestTenantSettingsGetReturnsSchemaVersionAndCaller(t *testing.T) {
	store := &fakePolicyStore{version: 4, values: map[string]interface{}{}}
	w := send(policyRouter(store, uuid.New(), false), http.MethodGet, "/api/v1/tenant/settings", "", nil)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"4"` {
		t.Fatalf("status %d etag %q", w.Code, w.Header().Get("ETag"))
	}
	var body struct {
		Version  int64                  `json:"version"`
		Values   map[string]interface{} `json:"values"`
		Schema   []tenantpolicy.Def     `json:"schema"`
		ClientIP string                 `json:"client_ip"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Version != 4 || len(body.Schema) != len(tenantpolicy.Schema) || body.ClientIP != "198.51.100.7" ||
		body.Values[tenantpolicy.KeyPasswordMinLength] != float64(tenantpolicy.PlatformPasswordMinLength) {
		t.Fatalf("unexpected body %s", w.Body.String())
	}
}

func TestTenantSettingsPatchNeedsCurrentVersion(t *testing.T) {
	store := &fakePolicyStore{version: 2, values: map[string]interface{}{}}
	r := policyRouter(store, uuid.New(), false)
	patch := map[string]interface{}{"values": map[string]interface{}{tenantpolicy.KeyPasswordMinLength: 14}}

	if w := send(r, http.MethodPatch, "/api/v1/tenant/settings", "", patch); w.Code != http.StatusPreconditionRequired {
		t.Fatalf("without If-Match: %d", w.Code)
	}
	if w := send(r, http.MethodPatch, "/api/v1/tenant/settings", `"1"`, patch); w.Code != http.StatusConflict || w.Header().Get("ETag") != `"2"` {
		t.Fatalf("stale version: %d %q", w.Code, w.Header().Get("ETag"))
	}
	w := send(r, http.MethodPatch, "/api/v1/tenant/settings", `W/"2"`, map[string]interface{}{
		"values": map[string]interface{}{tenantpolicy.KeyPasswordMinLength: 14}, "reason": "audit finding 12",
	})
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"3"` || store.values[tenantpolicy.KeyPasswordMinLength] != 14 {
		t.Fatalf("patch: %d %s", w.Code, w.Body.String())
	}
	if store.last.Reason != "audit finding 12" || store.last.ActorID == nil || store.last.IP != "198.51.100.7" {
		t.Fatalf("change not attributed: %+v", store.last)
	}
}

func TestTenantSettingsRejectsInvalidValues(t *testing.T) {
	store := &fakePolicyStore{version: 1, values: map[string]interface{}{}}
	r := policyRouter(store, uuid.New(), false)
	for _, values := range []map[string]interface{}{
		{tenantpolicy.KeyPasswordMinLength: 4},
		{tenantpolicy.KeySessionMaxHours: 48},
		{"security.zero_trust_mode": true},
		{tenantpolicy.KeyAllowedIPRanges: []string{"not-an-ip"}},
	} {
		if w := send(r, http.MethodPatch, "/api/v1/tenant/settings", `"1"`, map[string]interface{}{"values": values}); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%v: status %d", values, w.Code)
		}
	}
	if w := send(r, http.MethodPatch, "/api/v1/tenant/settings", `"1"`, map[string]interface{}{"security": map[string]interface{}{}}); w.Code != http.StatusBadRequest {
		t.Errorf("old section-shaped body: status %d", w.Code)
	}
	if store.version != 1 {
		t.Fatal("an invalid change was saved")
	}
}

func TestTenantSettingsRefusesAllowlistThatLocksOutTheCaller(t *testing.T) {
	store := &fakePolicyStore{version: 1, values: map[string]interface{}{}}
	lockout := map[string]interface{}{"values": map[string]interface{}{tenantpolicy.KeyAllowedIPRanges: []string{"10.0.0.0/8"}}}

	w := send(policyRouter(store, uuid.New(), false), http.MethodPatch, "/api/v1/tenant/settings", `"1"`, lockout)
	if w.Code != http.StatusUnprocessableEntity || store.version != 1 {
		t.Fatalf("tenant admin locked themselves out: %d %s", w.Code, w.Body.String())
	}
	ok := map[string]interface{}{"values": map[string]interface{}{tenantpolicy.KeyAllowedIPRanges: []string{"10.0.0.0/8", "198.51.100.0/24"}}}
	if w := send(policyRouter(store, uuid.New(), false), http.MethodPatch, "/api/v1/tenant/settings", `"1"`, ok); w.Code != http.StatusOK {
		t.Fatalf("range including the caller refused: %d %s", w.Code, w.Body.String())
	}
	// a platform admin may set a list that does not include their own address
	if w := send(policyRouter(store, uuid.New(), true), http.MethodPatch, "/api/v1/tenant/settings", `"2"`, lockout); w.Code != http.StatusOK {
		t.Fatalf("platform admin refused: %d %s", w.Code, w.Body.String())
	}
}

func TestTenantSettingsValidateDoesNotSave(t *testing.T) {
	store := &fakePolicyStore{version: 1, values: map[string]interface{}{}}
	w := send(policyRouter(store, uuid.New(), false), http.MethodPost, "/api/v1/tenant/settings/validate", `"1"`,
		map[string]interface{}{"values": map[string]interface{}{tenantpolicy.KeySessionMaxHours: 8}})
	if w.Code != http.StatusOK || store.version != 1 || len(store.values) != 0 {
		t.Fatalf("validate saved: %d version %d", w.Code, store.version)
	}
}

func TestTenantSettingsHistoryPages(t *testing.T) {
	store := &fakePolicyStore{version: 1}
	for id := int64(5); id >= 1; id-- {
		store.history = append(store.history, tenantpolicy.HistoryEntry{ID: id, ChangeType: "update", Changes: []tenantpolicy.ValueChange{}})
	}
	r := policyRouter(store, uuid.New(), false)
	var page struct {
		History    []tenantpolicy.HistoryEntry `json:"history"`
		NextBefore int64                       `json:"next_before"`
	}
	w := send(r, http.MethodGet, "/api/v1/tenant/settings/history?limit=2", "", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.History) != 2 || page.History[0].ID != 5 || page.NextBefore != 4 {
		t.Fatalf("first page %s", w.Body.String())
	}
	page.NextBefore = 0
	w = send(r, http.MethodGet, "/api/v1/tenant/settings/history?limit=2&before=2", "", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.History) != 1 || page.History[0].ID != 1 || page.NextBefore != 0 {
		t.Fatalf("last page %s", w.Body.String())
	}
}

func TestTenantSettingsRestoreUnknownEntry(t *testing.T) {
	store := &fakePolicyStore{version: 1}
	if w := send(policyRouter(store, uuid.New(), false), http.MethodPost, "/api/v1/tenant/settings/restore/99", `"1"`, nil); w.Code != http.StatusNotFound {
		t.Fatalf("status %d", w.Code)
	}
}
