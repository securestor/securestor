package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/notify"
)

type fakeNotifications struct {
	tenant, user uuid.UUID
	query        notify.ListQuery
	marked       []uuid.UUID
	markCalled   bool
	deleted      uuid.UUID
	saved        notify.Preferences
}

func (f *fakeNotifications) owner(t, u uuid.UUID) { f.tenant, f.user = t, u }

func (f *fakeNotifications) List(_ context.Context, t, u uuid.UUID, q notify.ListQuery) (*notify.Page, error) {
	f.owner(t, u)
	f.query = q
	if q.Category == "bad" {
		return nil, notify.ErrInvalidQuery
	}
	return &notify.Page{Items: []notify.Notification{{ID: uuid.New(), Title: "x"}}, NextCursor: "c2"}, nil
}
func (f *fakeNotifications) UnreadCount(_ context.Context, t, u uuid.UUID) (int, error) {
	f.owner(t, u)
	return 7, nil
}
func (f *fakeNotifications) MarkRead(_ context.Context, t, u uuid.UUID, ids []uuid.UUID) (int64, error) {
	f.owner(t, u)
	f.markCalled, f.marked = true, ids
	return int64(len(ids)), nil
}
func (f *fakeNotifications) Delete(_ context.Context, t, u, id uuid.UUID) error {
	f.owner(t, u)
	f.deleted = id
	if id == uuid.Nil {
		return notify.ErrNotFound
	}
	return nil
}
func (f *fakeNotifications) GetPreferences(_ context.Context, t, u uuid.UUID) (notify.Preferences, error) {
	f.owner(t, u)
	return notify.Preferences{}.Resolve(), nil
}
func (f *fakeNotifications) SavePreferences(_ context.Context, t, u uuid.UUID, p notify.Preferences) (notify.Preferences, error) {
	f.owner(t, u)
	if err := p.Validate(); err != nil {
		return nil, notify.ErrInvalidQuery
	}
	f.saved = p
	return p.Resolve(), nil
}

func notificationRouter(store *fakeNotifications, tenant, user uuid.UUID) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("tenant_id", tenant)
		c.Set("user_id", user)
	})
	NewNotificationHandler(store).RegisterRoutes(r.Group("/api/v1"))
	return r
}

func doJSON(r http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestNotificationRoutesActOnTheCallerOnly(t *testing.T) {
	tenant, user := uuid.New(), uuid.New()
	store := &fakeNotifications{}
	r := notificationRouter(store, tenant, user)

	w := doJSON(r, "GET", "/api/v1/notifications?limit=5&category=exploited&unread=true&cursor=c1", "")
	if w.Code != 200 || store.tenant != tenant || store.user != user {
		t.Fatalf("list: %d %s (acted for %v/%v)", w.Code, w.Body, store.tenant, store.user)
	}
	if q := store.query; q.Limit != 5 || q.Category != "exploited" || !q.UnreadOnly || q.Cursor != "c1" {
		t.Errorf("query %+v", q)
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || !strings.Contains(w.Body.String(), `"next_cursor":"c2"`) {
		t.Errorf("headers %v body %s", w.Header(), w.Body)
	}
	if w := doJSON(r, "GET", "/api/v1/notifications?category=bad", ""); w.Code != 400 {
		t.Errorf("bad category: %d", w.Code)
	}
	if w := doJSON(r, "GET", "/api/v1/notifications/unread-count", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"count":7`) {
		t.Errorf("count: %d %s", w.Code, w.Body)
	}
}

func TestMarkReadNeedsIDsOrAll(t *testing.T) {
	store := &fakeNotifications{}
	r := notificationRouter(store, uuid.New(), uuid.New())
	if w := doJSON(r, "POST", "/api/v1/notifications/read", `{}`); w.Code != 400 || store.markCalled {
		t.Fatalf("empty body must not clear the inbox: %d", w.Code)
	}
	if w := doJSON(r, "POST", "/api/v1/notifications/read", `{"all":true}`); w.Code != 200 || !store.markCalled || store.marked != nil {
		t.Fatalf("all: %d %v", w.Code, store.marked)
	}
	id := uuid.New()
	if w := doJSON(r, "POST", "/api/v1/notifications/read", `{"ids":["`+id.String()+`"]}`); w.Code != 200 || len(store.marked) != 1 || store.marked[0] != id {
		t.Fatalf("ids: %d %v", w.Code, store.marked)
	}
	ids := make([]string, 501)
	for i := range ids {
		ids[i] = `"` + uuid.NewString() + `"`
	}
	if w := doJSON(r, "POST", "/api/v1/notifications/read", `{"ids":[`+strings.Join(ids, ",")+`]}`); w.Code != 400 {
		t.Errorf("501 ids: %d", w.Code)
	}
}

func TestDeleteAndPreferences(t *testing.T) {
	store := &fakeNotifications{}
	r := notificationRouter(store, uuid.New(), uuid.New())
	id := uuid.New()
	if w := doJSON(r, "DELETE", "/api/v1/notifications/"+id.String(), ""); w.Code != 204 || store.deleted != id {
		t.Errorf("delete: %d", w.Code)
	}
	if w := doJSON(r, "DELETE", "/api/v1/notifications/"+uuid.Nil.String(), ""); w.Code != 404 {
		t.Errorf("missing: %d", w.Code)
	}
	if w := doJSON(r, "DELETE", "/api/v1/notifications/not-a-uuid", ""); w.Code != 404 {
		t.Errorf("bad id: %d", w.Code)
	}

	w := doJSON(r, "GET", "/api/v1/notifications/preferences", "")
	var got struct {
		Preferences notify.Preferences `json:"preferences"`
		Categories  []string           `json:"categories"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Categories) != len(notify.Categories) || len(got.Preferences) != len(notify.Categories) {
		t.Fatalf("get prefs: %d %s", w.Code, w.Body)
	}
	if w := doJSON(r, "PUT", "/api/v1/notifications/preferences", `{"preferences":{"downloads":{"in_app":false,"email":false,"min_severity":"info"}}}`); w.Code != 200 || store.saved["downloads"].InApp {
		t.Errorf("save: %d %s", w.Code, w.Body)
	}
	if w := doJSON(r, "PUT", "/api/v1/notifications/preferences", `{"preferences":{"nope":{"min_severity":"info"}}}`); w.Code != 400 {
		t.Errorf("unknown category saved: %d", w.Code)
	}
}

func multipartForm(t *testing.T, parts map[string]string) *multipart.Form {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for name, content := range parts {
		w, _ := mw.CreateFormFile(name, name)
		w.Write([]byte(content))
	}
	mw.Close()
	form, err := multipart.NewReader(&buf, mw.Boundary()).ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	return form
}

func TestSignatureFromForm(t *testing.T) {
	if m, err := signatureFromForm(multipartForm(t, map[string]string{})); m != nil || err != nil {
		t.Fatalf("no parts: %v %v", m, err)
	}
	m, err := signatureFromForm(multipartForm(t, map[string]string{"signature_bundle": ` {"mediaType":"x"} `}))
	if err != nil || string(m.Bundle) != `{"mediaType":"x"}` {
		t.Fatalf("bundle: %+v %v", m, err)
	}
	m, err = signatureFromForm(multipartForm(t, map[string]string{"signature": "c2ln", "certificate": "-----BEGIN CERTIFICATE-----"}))
	if err != nil || m.Signature != "c2ln" || m.Certificate == "" {
		t.Fatalf("signature: %+v %v", m, err)
	}
	for name, parts := range map[string]map[string]string{
		"both":             {"signature_bundle": `{}`, "signature": "x"},
		"certificate only": {"certificate": "pem"},
		"bundle not json":  {"signature_bundle": "not json"},
		"too large":        {"signature": strings.Repeat("a", maxSignaturePart+1)},
	} {
		if _, err := signatureFromForm(multipartForm(t, parts)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestFilterSigningOverviewHidesRepositories(t *testing.T) {
	open, hidden := uuid.New(), uuid.New()
	ov := &embedded.SigningOverview{
		Repositories: []embedded.RepositorySigning{
			{RepositoryID: open, Artifacts: 3, Verified: 2, Unsigned: 1},
			{RepositoryID: hidden, Artifacts: 5, Invalid: 5},
		},
		Attention: []embedded.SigningAttention{{RepositoryID: hidden}, {RepositoryID: open}},
	}
	filterSigningOverview(ov, map[uuid.UUID]bool{hidden: true})
	if len(ov.Repositories) != 1 || ov.Repositories[0].RepositoryID != open {
		t.Fatalf("repositories %+v", ov.Repositories)
	}
	if ov.Totals.Artifacts != 3 || ov.Totals.Invalid != 0 || ov.Totals.Verified != 2 {
		t.Errorf("totals %+v", ov.Totals)
	}
	if len(ov.Attention) != 1 || ov.Attention[0].RepositoryID != open {
		t.Errorf("attention %+v", ov.Attention)
	}
}
