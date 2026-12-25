package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/attestation"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/repoaccess"
)

type hiding struct {
	repoaccess.Source
	repos map[uuid.UUID]bool
}

func (h hiding) HiddenRepositories(context.Context, repoaccess.Caller) (map[uuid.UUID]bool, error) {
	return h.repos, nil
}

func TestEvidenceDownload(t *testing.T) {
	db := sbomTestDB(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slug := "evidence-" + uuid.NewString()[:8]
	digest := strings.Repeat("ab", 32)
	var tenant, user, repo, artifact uuid.UUID
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenant))
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2, $2::varchar || '@example.test') RETURNING user_id`, tenant, slug).Scan(&user))
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`, tenant, slug).Scan(&repo))
	must(db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, '../../fw "x".bin', '1', 'generic', 1, $3, $4) RETURNING artifact_id`, tenant, repo, "sha256:"+digest, user).Scan(&artifact))
	ctx := database.WithTenantScope(context.Background(), tenant)
	attestations := attestation.NewStore(db)
	_, err := attestations.Add(ctx, tenant, artifact, []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"fw","digest":{"sha256":"`+digest+`"}}],
		"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`), "ci")
	must(err)

	_, priv, _ := ed25519.GenerateKey(nil)
	engine := promotion.NewEngine(promotion.NewStore(db), nil)
	engine.Signer = auditchain.NewSigner(priv)
	_, err = engine.Store.Create(ctx, tenant, user, promotion.LifecycleInput{Name: "standard", Stages: []promotion.StageInput{{Name: "release"}}})
	must(err)
	bs, actor := builds.NewStore(db), builds.Actor{UserID: user}
	b, _, err := bs.Start(ctx, tenant, actor, builds.StartInput{Name: "org/fw", Number: "7", Lifecycle: "standard"})
	must(err)
	_, err = bs.Link(ctx, tenant, b.ID, actor, []uuid.UUID{artifact}, nil)
	must(err)
	_, err = bs.Finish(ctx, tenant, b.ID, actor, builds.FinishInput{Status: builds.StatusPassed})
	must(err)
	p, _, err := engine.Request(ctx, tenant, promotion.Actor{UserID: user}, b.ID, promotion.RequestInput{Stage: "release"})
	must(err)

	gin.SetMode(gin.TestMode)
	get := func(as uuid.UUID, hidden map[uuid.UUID]bool, path string) *httptest.ResponseRecorder {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Set("tenant_id", as)
			c.Set("user_id", user)
			c.Request = c.Request.WithContext(database.WithTenantScope(c.Request.Context(), as))
		}, repoaccess.Middleware(hiding{repos: hidden}))
		NewPromotionHandler(engine, EvidenceSources{Builds: bs, Attestations: attestations}).RegisterRoutes(r.Group("/api/v1"))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1"+path, nil))
		return w
	}
	proofPath, evidencePath := "/promotions/"+p.ID.String()+"/proof", "/builds/"+b.ID.String()+"/evidence"

	w := get(tenant, nil, "/promotions/keys?format=pem")
	named, keys, err := proof.ReadKeyFile(w.Body.Bytes())
	if err != nil || named != tenant {
		t.Fatalf("%s %v", w.Body, err)
	}
	if w = get(tenant, nil, "/promotions/keys"); w.Code != 200 || !strings.Contains(w.Body.String(), `"current":true`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = get(tenant, nil, proofPath)
	got, err := proof.Verify(w.Body.Bytes(), keys)
	if err != nil || !got.Covers(digest) || w.Header().Get("Content-Disposition") != `attachment; filename="org_fw-7-release-proof.json"` {
		t.Fatalf("%v %v", err, w.Header())
	}

	w = get(tenant, nil, evidencePath)
	z, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatalf("%d %v", w.Code, err)
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		if strings.Contains(f.Name, "..") && strings.Contains(f.Name, "../") {
			t.Fatalf("path %q", f.Name)
		}
		r, _ := f.Open()
		data, _ := io.ReadAll(r)
		name := strings.TrimPrefix(f.Name, "org_fw-7-evidence/")
		if dir, _, ok := strings.Cut(name, "/"); ok {
			name = dir
		}
		files[name] = data
	}
	if len(files) != 8 {
		t.Fatalf("%v", z.File)
	}
	if _, err := proof.Verify(files["proofs"], keys); err != nil {
		t.Fatal(err)
	}
	if a, err := attestation.Parse(files["attestations"]); err != nil || !a.Matches(digest) {
		t.Fatal(err)
	}
	var promotions []promotion.Promotion
	if err := json.Unmarshal(files["promotions.json"], &promotions); err != nil || len(promotions) != 1 || promotions[0].RequestedBy.Name != slug {
		t.Fatalf("%s %v", files["promotions.json"], err)
	}
	if !strings.Contains(string(files["stages.json"]), `"current": true`) || !strings.Contains(string(files["build.json"]), digest) {
		t.Fatalf("%s %s", files["stages.json"], files["build.json"])
	}

	var released promotion.BuildReleases
	if err := json.Unmarshal(files["releases.json"], &released); err != nil || len(released.Products)+len(released.Rollouts) != 0 {
		t.Fatalf("%s %v", files["releases.json"], err)
	}

	// A caller who cannot see one of the repositories gets neither; other tenants find nothing.
	for _, path := range []string{proofPath, evidencePath} {
		if w := get(tenant, map[uuid.UUID]bool{repo: true}, path); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
		if w := get(uuid.New(), nil, path); w.Code != http.StatusNotFound {
			t.Errorf("%s from another tenant: %d", path, w.Code)
		}
	}
	for path, want := range map[string]int{"/promotions/x/proof": 400, "/builds/x/evidence": 400, fmt.Sprintf("/promotions/%s/proof", uuid.New()): 404} {
		if w := get(tenant, nil, path); w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}
