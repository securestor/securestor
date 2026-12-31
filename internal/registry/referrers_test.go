package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
)

const referrerConfigType = "application/vnd.oci.image.config.v1+json"

func referrerError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var result struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Errors) != 1 || result.Errors[0].Code != code {
		t.Fatalf("status %d body %s; want %d %s", w.Code, w.Body.String(), status, code)
	}
}

func referrerIndex(t *testing.T, w *httptest.ResponseRecorder) []descriptor {
	t.Helper()
	var result manifestDoc
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != mtOCIIndex || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.SchemaVersion != 2 || result.MediaType != mtOCIIndex || result.Manifests == nil || w.Header().Get("Link") != "" || w.Header().Get("Docker-Content-Digest") != "" {
		t.Fatalf("referrers response %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	return result.Manifests
}

func referrerDocument(t *testing.T, subject, configDigest, artifactType, note string, index bool) []byte {
	t.Helper()
	doc := map[string]any{"schemaVersion": 2, "mediaType": mtOCIManifest, "annotations": map[string]string{"org.opencontainers.image.title": note}}
	if index {
		doc["mediaType"] = mtOCIIndex
		doc["manifests"] = []descriptor{}
	} else {
		doc["config"] = descriptor{MediaType: referrerConfigType, Digest: configDigest, Size: 2}
		doc["layers"] = []descriptor{}
	}
	if subject != "" {
		doc["subject"] = descriptor{MediaType: mtOCIManifest, Digest: subject, Size: 1}
	}
	if artifactType != "" {
		doc["artifactType"] = artifactType
	}
	body, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func referrerTitles(list []descriptor) []string {
	var out []string
	for _, d := range list {
		out = append(out, d.Annotations["org.opencontainers.image.title"])
	}
	return out
}

func pushReferrer(f *fixture, repo, tag string, body []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.expect(f.do(http.MethodPut, "/v2/"+repo+"/app/manifests/"+tag, "key-a:rw", bytes.NewReader(body)), http.StatusCreated)
}

func TestReferrersPathAndAccess(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	path := "/v2/containers/app/referrers/" + subject
	if got, ok := parseDockerPath("/containers/team/app/referrers/" + subject); !ok || got != (dockerPath{"containers", "team/app", "referrers", subject}) {
		t.Fatalf("path %+v %t", got, ok)
	}
	referrerError(t, f.do("GET", path, "", nil), 401, "UNAUTHORIZED")
	referrerError(t, f.do("POST", path, "key-a:ro", nil), 403, "DENIED")
	reader := f.principal("key-a:ro")
	scopes := reader.Scopes
	reader.Scopes = nil
	referrerError(t, f.do("GET", path, "key-a:ro", nil), 403, "DENIED")
	reader.Scopes = scopes
	referrerError(t, f.do("GET", "/v2/missing/app/referrers/"+subject, "key-a:ro", nil), 404, "NAME_UNKNOWN")
	referrerError(t, f.do("GET", "/v2/containers/APP/referrers/"+subject, "key-a:ro", nil), 404, "NAME_INVALID")
	referrerError(t, f.do("GET", "/v2/containers/app/referrers/invalid", "key-a:ro", nil), 400, "DIGEST_INVALID")
	for _, method := range []string{"POST", "PUT", "DELETE", "HEAD"} {
		referrerError(t, f.do(method, path, "key-a:rw", nil), 405, "UNSUPPORTED")
	}
	f.svc.Permissions = &fakePerms{grants: map[uuid.UUID]map[uuid.UUID]repoaccess.Level{f.repo("containers").ID: {f.principal("key-a:rw").UserID: repoaccess.Read}}}
	referrerError(t, f.do("GET", path, "key-a:ro", nil), 404, "NAME_UNKNOWN")
}

func TestReferrersInactive(t *testing.T) {
	f := newFixture(t)
	subject := sha256Digest([]byte("subject"))
	cfg := f.pushBlob("app", []byte("{}"))
	referrerError(t, f.do("GET", "/v2/containers/app/referrers/"+subject, "key-a:ro", nil), 404, "UNSUPPORTED")
	w := pushReferrer(f, "containers", "ref", referrerDocument(t, subject, cfg, "example/type", "note", false))
	if w.Header().Get("OCI-Subject") != "" {
		t.Fatal("inactive header present")
	}
}

func TestReferrersHostedDescriptors(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	cfg := f.pushBlob("app", []byte("{}"))
	want := map[string]descriptor{}
	for _, tc := range []struct {
		tag, typ, wantType, media string
		index                     bool
	}{{"explicit", "example/type", "example/type", mtOCIManifest, false}, {"implicit", "", referrerConfigType, mtOCIManifest, false}, {"index", "example/index", "example/index", mtOCIIndex, true}} {
		body := referrerDocument(t, subject, cfg, tc.typ, tc.tag, tc.index)
		pushReferrer(f, "containers", tc.tag, body)
		digest := sha256Digest(body)
		want[digest] = descriptor{MediaType: tc.media, Digest: digest, Size: int64(len(body)), ArtifactType: tc.wantType, Annotations: map[string]string{"org.opencontainers.image.title": tc.tag}}
	}
	// The metadata-only list does not apply the existing download gate.
	f.blocked["app@explicit"] = true
	w := f.do("GET", "/v2/containers/app/referrers/"+subject, "key-a:ro", nil)
	got := referrerIndex(t, w)
	if len(got) != len(want) || w.Header().Get("OCI-Filters-Applied") != "" {
		t.Fatalf("descriptors %v, headers %v", got, w.Header())
	}
	for _, d := range got {
		if !reflect.DeepEqual(d, want[d.Digest]) {
			t.Fatalf("descriptor %+v want %+v", d, want[d.Digest])
		}
	}
}

func TestReferrersEmpty(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("empty"))
	cfg := f.pushBlob("app", []byte("{}"))
	pushReferrer(f, "containers", "ordinary", referrerDocument(t, "", cfg, "", "ordinary", false))
	for _, name := range []string{"app", "unregistered"} {
		w := f.do("GET", "/v2/containers/"+name+"/referrers/"+subject, "key-a:ro", nil)
		if got := referrerIndex(t, w); len(got) != 0 || !strings.Contains(w.Body.String(), `"manifests":[]`) {
			t.Fatalf("empty got %s", w.Body.String())
		}
	}
}

func TestReferrersDeduplicate(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	cfg := f.pushBlob("app", []byte("{}"))
	body := referrerDocument(t, subject, cfg, "example/type", "note", false)
	pushReferrer(f, "containers", "tag", body)
	pushReferrer(f, "containers", sha256Digest(body), body)
	if got := referrerIndex(t, f.do("GET", "/v2/containers/app/referrers/"+subject, "key-a:ro", nil)); len(got) != 1 || got[0].Digest != sha256Digest(body) {
		t.Fatalf("duplicates %+v", got)
	}
}

func TestReferrersFilter(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	cfg := f.pushBlob("app", []byte("{}"))
	pushReferrer(f, "containers", "manifest", referrerDocument(t, subject, cfg, "example/type", "manifest", false))
	pushReferrer(f, "containers", "index", referrerDocument(t, subject, cfg, "", "index", true))
	path := "/v2/containers/app/referrers/" + subject
	for _, tc := range []struct {
		query, header string
		n             int
	}{{"", "", 2}, {"?artifactType=example/type", "artifactType", 1}, {"?artifactType=example/TYPE", "artifactType", 0}, {"?artifactType=", "artifactType", 1}} {
		w := f.do("GET", path+tc.query, "key-a:ro", nil)
		got := referrerIndex(t, w)
		if len(got) != tc.n || w.Header().Get("OCI-Filters-Applied") != tc.header {
			t.Fatalf("filter %q got %+v %v", tc.query, got, w.Header())
		}
		if tc.query == "?artifactType=example/type" && got[0].ArtifactType != "example/type" {
			t.Fatal("wrong exact match")
		}
		if tc.query == "?artifactType=" && got[0].ArtifactType != "" {
			t.Fatal("wrong empty match")
		}
	}
}

func TestReferrersSubjectHeader(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	cfg := f.pushBlob("app", []byte("{}"))
	for _, tc := range []struct {
		tag, subject string
		index        bool
	}{{"manifest", subject, false}, {"index", subject, true}, {"ordinary", "", false}} {
		w := pushReferrer(f, "containers", tc.tag, referrerDocument(t, tc.subject, cfg, "", "note", tc.index))
		if got := w.Header().Get("OCI-Subject"); got != tc.subject {
			t.Fatalf("%s header %q", tc.tag, got)
		}
	}
}

func TestReferrersVerifyStoredSubject(t *testing.T) {
	f := newFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	other := sha256Digest([]byte("other"))
	cfg := f.pushBlob("app", []byte("{}"))
	body := referrerDocument(t, other, cfg, "example/type", "note", false)
	pushReferrer(f, "containers", "other", body)
	a, err := f.mem.FindArtifact(context.Background(), f.repo("containers"), "app", "other")
	if err != nil {
		t.Fatal(err)
	}
	a.Metadata["subject_digest"] = subject
	if got := referrerIndex(t, f.do("GET", "/v2/containers/app/referrers/"+subject, "key-a:ro", nil)); len(got) != 0 || a.Metadata["subject_digest"] != subject {
		t.Fatalf("subject mismatch %+v", got)
	}
}

func TestReferrersVirtual(t *testing.T) {
	f, v, remote := virtualFixture(t)
	f.svc.referrersEnabled.Store(true)
	subject := sha256Digest([]byte("subject"))
	dall := f.repo("dockerall")
	first := f.repo("containers")
	second := &models.Repository{ID: uuid.New(), TenantID: f.tenantA, Name: "containers2", Type: "docker", RepositoryType: "local"}
	f.mem.repos = append(f.mem.repos, second)
	v.members[dall.ID] = []*models.Repository{first, second, f.repo("hub")}
	for _, tc := range []struct {
		repo      *models.Repository
		tag, note string
	}{{first, "shared", "first"}, {second, "shared", "second"}, {second, "unique", "unique"}} {
		// Empty index documents require no configuration blobs.
		pushReferrer(f, tc.repo.Name, tc.tag, referrerDocument(t, subject, "", "example/index", tc.note, true))
	}
	path := "/v2/dockerall/app/referrers/" + subject
	got := referrerIndex(t, f.do("GET", path, "key-a:ro", nil))
	// Both members use the tag "shared", for different referrers: none is lost.
	if titles := referrerTitles(got); !slices.Equal(titles, []string{"first", "second", "unique"}) {
		t.Fatalf("virtual referrers %v", titles)
	}
	// The same referrer in two members is listed once.
	pushReferrer(f, second.Name, "copy", referrerDocument(t, subject, "", "example/index", "first", true))
	if titles := referrerTitles(referrerIndex(t, f.do("GET", path, "key-a:ro", nil))); !slices.Equal(titles, []string{"first", "second", "unique"}) {
		t.Fatalf("copied referrer %v", titles)
	}
	// A stage view lists only what was promoted.
	promoted, err := f.mem.FindArtifact(context.Background(), second, "app", "shared")
	if err != nil {
		t.Fatal(err)
	}
	f.svc.StageViews = &fakeStages{view: dall.ID, filter: &StageFilter{Artifacts: map[uuid.UUID]bool{promoted.ID: true}}}
	if titles := referrerTitles(referrerIndex(t, f.do("GET", path, "key-a:ro", nil))); !slices.Equal(titles, []string{"second"}) {
		t.Fatalf("stage view %v", titles)
	}
	f.svc.StageViews = nil
	w := f.do("GET", path+"?artifactType=miss", "key-a:ro", nil)
	if len(referrerIndex(t, w)) != 0 || w.Header().Get("OCI-Filters-Applied") != "artifactType" {
		t.Fatal("filtered virtual response")
	}
	missing := "/v2/dockerall/app/referrers/" + sha256Digest([]byte("missing"))
	referrerError(t, f.do("GET", missing, "key-a:ro", nil), 404, "UNSUPPORTED")
	v.members[dall.ID] = []*models.Repository{first, second}
	if len(referrerIndex(t, f.do("GET", missing, "key-a:ro", nil))) != 0 {
		t.Fatal("local-only empty")
	}
	// A member without read permission is not listed.
	f.svc.Permissions = &fakePerms{grants: map[uuid.UUID]map[uuid.UUID]repoaccess.Level{second.ID: {f.principal("key-a:rw").UserID: repoaccess.Read}}}
	if got := referrerIndex(t, f.do("GET", path, "key-a:ro", nil)); len(got) != 1 || got[0].Annotations["org.opencontainers.image.title"] != "first" {
		t.Fatalf("virtual permission %+v", got)
	}
	if len(remote.calls) != 0 {
		t.Fatalf("remote calls %+v", remote.calls)
	}
}

func TestReferrersRemote(t *testing.T) {
	f, remote := remoteFixture(t)
	f.svc.referrersEnabled.Store(true)
	referrerError(t, f.do("GET", "/v2/hub/app/referrers/"+sha256Digest([]byte("subject")), "key-a:ro", nil), 404, "UNSUPPORTED")
	if len(remote.calls) != 0 {
		t.Fatalf("proxy calls %+v", remote.calls)
	}
}

func TestReferrersActivationRunner(t *testing.T) {
	f := newFixture(t)
	db, _ := onDatabase(t, f, "containers", "docker")
	ctx := database.WithSystemScope(context.Background())
	t.Run("finished", func(t *testing.T) {
		s := &Service{Backend: WithVirtual(&SQLBackend{DB: db})}
		s.runReferrerActivation(ctx, time.Millisecond, s.BackfillReferrerSubjects)
		if !s.referrersEnabled.Load() {
			t.Fatal("not active")
		}
	})
	t.Run("lock_busy_then_finished", func(t *testing.T) {
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err = conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", referrerBackfillLockKey); err != nil {
			t.Fatal(err)
		}
		defer conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", referrerBackfillLockKey)
		s := &Service{Backend: WithVirtual(&SQLBackend{DB: db})}
		runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.runReferrerActivation(runCtx, 5*time.Millisecond, s.BackfillReferrerSubjects)
		}()
		time.Sleep(30 * time.Millisecond)
		if s.referrersEnabled.Load() {
			t.Fatal("enabled with lock held")
		}
		if _, err = conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", referrerBackfillLockKey); err != nil {
			t.Fatal(err)
		}
		<-done
		if !s.referrersEnabled.Load() {
			t.Fatal("not enabled after release")
		}
	})
	t.Run("non_sql_cancel", func(t *testing.T) {
		s := &Service{Backend: newMem()}
		runCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
		defer cancel()
		s.runReferrerActivation(runCtx, time.Millisecond, s.BackfillReferrerSubjects)
		if s.referrersEnabled.Load() {
			t.Fatal("non-SQL activated")
		}
	})
}

// Storage or a key service that does not answer at the start must not leave
// older referrers out: the scan runs again before the API is enabled.
func TestReferrersActivationAfterReadErrors(t *testing.T) {
	outage := ReferrerBackfill{State: "finished_with_warnings", Unreadable: 3, ReadErrors: 3}
	damaged := ReferrerBackfill{State: "finished_with_warnings", Unreadable: 1, DigestMismatch: 1}
	type step struct {
		out ReferrerBackfill
		err error
	}
	for _, tc := range []struct {
		name  string
		steps []step // the last one repeats
		scans int
	}{
		{"outage ends", []step{{outage, nil}, {outage, nil}, {ReferrerBackfill{State: "scan_finished"}, nil}}, 3},
		{"missing or damaged manifests do not wait", []step{{damaged, nil}}, 1},
		{"one manifest is never readable", []step{{outage, nil}}, referrerReadAttempts},
		{"a failed scan does not count", []step{{ReferrerBackfill{State: "incomplete"}, errors.New("no database")}, {ReferrerBackfill{State: "not_run_lock_busy"}, nil}, {outage, nil}}, 2 + referrerReadAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, scans := &Service{}, 0
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			s.runReferrerActivation(ctx, time.Microsecond, func(context.Context) (ReferrerBackfill, error) {
				if s.referrersEnabled.Load() {
					t.Error("enabled before the scan")
				}
				st := tc.steps[min(scans, len(tc.steps)-1)]
				scans++
				return st.out, st.err
			})
			if scans != tc.scans || !s.referrersEnabled.Load() {
				t.Fatalf("%d scans, enabled %t; want %d", scans, s.referrersEnabled.Load(), tc.scans)
			}
		})
	}
}

type failingBlobs struct {
	*memBackend
	err error
}

func (b failingBlobs) OpenBlob(ctx context.Context, repo *models.Repository, id string) (Blob, error) {
	if b.err != nil {
		return nil, b.err
	}
	return b.memBackend.OpenBlob(ctx, repo, id)
}

func TestReferrerReadErrors(t *testing.T) {
	ctx, mem, repo := context.Background(), newMem(), &models.Repository{ID: uuid.New(), TenantID: uuid.New()}
	put := func(body string) string {
		digest := sha256Digest([]byte(body))
		if err := mem.PutBlob(ctx, repo, manifestID(digest), strings.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	good := put(`{"schemaVersion":2}`)
	for _, tc := range []struct {
		name, digest           string
		err                    error
		unreadable, readErrors int
	}{
		{"storage down", good, errors.New("connection refused"), 1, 1},
		{"missing", sha256Digest([]byte("missing")), nil, 1, 0},
		{"not JSON", put("{"), nil, 1, 0},
		{"old schema", put(`{"schemaVersion":1}`), nil, 1, 0},
	} {
		var out ReferrerBackfill
		_, err := (&Service{Backend: failingBlobs{mem, tc.err}}).backfillManifest(ctx, repo, tc.digest)
		if err == nil {
			t.Fatalf("%s: read", tc.name)
		}
		if err := out.recordReadFailure(ctx, uuid.New(), err); err != nil || out.Unreadable != tc.unreadable || out.ReadErrors != tc.readErrors {
			t.Errorf("%s: %+v %v", tc.name, out, err)
		}
	}
}
