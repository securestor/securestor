package embedded

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	_ "github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
)

// These tests need a disposable PostgreSQL database:
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_sbom_test?sslmode=disable go test ./internal/embedded/
//
// The database name must contain "test". Each test creates its own tenants and removes them afterwards.
var migrateOnce sync.Once

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var migrateErr error
	migrateOnce.Do(func() { migrateErr = database.RunMigrations(db) })
	if migrateErr != nil {
		t.Fatalf("migrations: %v", migrateErr)
	}
	return db
}

type fixture struct {
	db     *sql.DB
	svc    *Service
	tenant uuid.UUID
	repo   uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	db := testDB(t)
	f := &fixture{db: db, svc: NewService(db, nil)}
	f.tenant, f.repo = seedTenantRepo(t, db, "firmware")
	return f
}

func seedTenantRepo(t *testing.T, db *sql.DB, repoType string) (tenantID, repoID uuid.UUID) {
	t.Helper()
	slug := "t-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenantID) })
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, $3) RETURNING repository_id`,
		tenantID, "repo-"+slug, repoType).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	return tenantID, repoID
}

func seedArtifact(t *testing.T, db *sql.DB, tenantID, repoID uuid.UUID, typ, version string) *models.Artifact {
	t.Helper()
	a := &models.Artifact{TenantID: tenantID, RepositoryID: repoID, Type: typ, Version: version}
	if err := db.QueryRow(`INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum)
		VALUES ($1,$2,$3,$4,$5,1,'sha256:test') RETURNING artifact_id`,
		tenantID, repoID, "fw-"+uuid.NewString()[:6], version, typ).Scan(&a.ID); err != nil {
		t.Fatal(err)
	}
	return a
}

func cdxDoc(components ...string) []byte {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`)
	for i, c := range components {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

const (
	openssl = `{"type":"library","name":"openssl","version":"3.0.13","purl":"pkg:generic/openssl@3.0.13","licenses":[{"license":{"id":"Apache-2.0"}}]}`
	zlib    = `{"type":"library","name":"zlib","version":"1.3.1","purl":"pkg:generic/zlib@1.3.1"}`
	busybox = `{"type":"library","name":"BusyBox","version":"1.36.1"}`
	noVer   = `{"type":"library","name":"mystery"}`
)

func TestIngestSBOMStoresSummaryDocumentAndComponents(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	doc := cdxDoc(openssl, zlib, busybox)

	sum, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, doc, SBOMSourceUploaded, "", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if sum.Format != sbom.FormatCycloneDX || sum.SpecVersion != "1.5" || sum.ComponentCount != 3 || sum.Source != SBOMSourceUploaded ||
		sum.MissingPURLCount != 1 || sum.MissingVersionCount != 0 || sum.CreatedBy != "user-1" || len(sum.SHA256) != 64 {
		t.Fatalf("summary = %+v", sum)
	}

	got, raw, err := f.svc.GetSBOMDocument(ctx, f.tenant, art.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, doc) || got.ID != sum.ID {
		t.Fatal("the stored document must be byte-identical to what was uploaded")
	}

	comps, total, err := f.svc.ListSBOMComponents(ctx, f.tenant, art.ID, "", 100, 0)
	if err != nil || total != 3 || len(comps) != 3 {
		t.Fatalf("components = %d/%d, err = %v", len(comps), total, err)
	}
	if comps[0].Name != "BusyBox" || comps[1].Name != "openssl" {
		t.Errorf("components must be ordered case-insensitively by name: %+v", comps)
	}
	if len(comps[1].Licenses) != 1 || comps[1].Licenses[0] != "Apache-2.0" {
		t.Errorf("licenses = %+v", comps[1].Licenses)
	}

	filtered, total, err := f.svc.ListSBOMComponents(ctx, f.tenant, art.ID, "SSL", 100, 0)
	if err != nil || total != 1 || len(filtered) != 1 || filtered[0].Name != "openssl" {
		t.Fatalf("name filter: %+v total=%d err=%v", filtered, total, err)
	}
	page, total, err := f.svc.ListSBOMComponents(ctx, f.tenant, art.ID, "", 2, 2)
	if err != nil || total != 3 || len(page) != 1 {
		t.Fatalf("pagination: %d items, total=%d, err=%v", len(page), total, err)
	}
}

func TestIngestSBOMReplacesAndIsIdempotent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")

	first, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl, zlib), SBOMSourceUploaded, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var minID int64
	if err := f.db.QueryRow(`SELECT MIN(component_id) FROM artifact_sbom_components WHERE sbom_id = $1`, first.ID).Scan(&minID); err != nil {
		t.Fatal(err)
	}

	again, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl, zlib), SBOMSourceUploaded, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var minAgain int64
	_ = f.db.QueryRow(`SELECT MIN(component_id) FROM artifact_sbom_components WHERE sbom_id = $1`, first.ID).Scan(&minAgain)
	if again.ID != first.ID || minAgain != minID {
		t.Fatal("re-ingesting identical bytes must not rewrite the components")
	}

	changed, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(busybox), SBOMSourceUploaded, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if changed.ID != first.ID || changed.SHA256 == first.SHA256 || changed.ComponentCount != 1 {
		t.Fatalf("replacement = %+v", changed)
	}
	var n int
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM artifact_sbom_components WHERE artifact_id = $1`, art.ID).Scan(&n)
	if n != 1 {
		t.Fatalf("old components must be removed on replacement, found %d rows", n)
	}
}

func TestExtractedSBOMNeverReplacesUploaded(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")

	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}
	kept, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(zlib), SBOMSourceExtracted, "sbom.json", "")
	if err != nil {
		t.Fatal(err)
	}
	if kept.Source != SBOMSourceUploaded || kept.ComponentCount != 1 {
		t.Fatalf("an SBOM extracted from the archive replaced the explicitly uploaded one: %+v", kept)
	}
	comps, _, _ := f.svc.ListSBOMComponents(ctx, f.tenant, art.ID, "", 10, 0)
	if len(comps) != 1 || comps[0].Name != "openssl" {
		t.Fatalf("components = %+v", comps)
	}

	// The reverse is allowed: an explicit upload supersedes an extracted SBOM.
	art2 := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.1")
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art2.ID, cdxDoc(zlib), SBOMSourceExtracted, "a/sbom.json", ""); err != nil {
		t.Fatal(err)
	}
	up, err := f.svc.IngestSBOM(ctx, f.tenant, art2.ID, cdxDoc(openssl), SBOMSourceUploaded, "", "u")
	if err != nil || up.Source != SBOMSourceUploaded || up.SourcePath != "" {
		t.Fatalf("upload over extracted: %+v, err = %v", up, err)
	}
}

func TestConcurrentFirstIngestsAllSucceed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")

	const workers = 8
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl, zlib), SBOMSourceExtracted, "sbom.json", "")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ingest failed: %v", err)
		}
	}

	var sboms, comps int
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM artifact_sboms WHERE artifact_id = $1`, art.ID).Scan(&sboms)
	_ = f.db.QueryRow(`SELECT COUNT(*) FROM artifact_sbom_components WHERE artifact_id = $1`, art.ID).Scan(&comps)
	if sboms != 1 || comps != 2 {
		t.Fatalf("expected one SBOM with 2 components, found %d SBOMs and %d components", sboms, comps)
	}
}

func TestSBOMRejectsBadInput(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")

	for name, doc := range map[string][]byte{
		"not json":      []byte("<bom/>"),
		"no components": cdxDoc(),
		"unnamed":       cdxDoc(`{"type":"library"}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, doc, SBOMSourceUploaded, "", ""); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}

	_, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, make([]byte, sbom.MaxDocumentBytes+1), SBOMSourceUploaded, "", "")
	if !errors.Is(err, sbom.ErrTooLarge) || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized: err = %v", err)
	}
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), "other", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown source: err = %v", err)
	}
	if _, err := f.svc.GetSBOM(ctx, f.tenant, art.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a rejected document must leave nothing behind, got err = %v", err)
	}

	_, mavenRepo := seedTenantRepoIn(t, f, "maven")
	maven := seedArtifact(t, f.db, f.tenant, mavenRepo, "maven", "1.0.0")
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, maven.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatalf("an SBOM can be attached to any artifact type: %v", err)
	}
}

// seedTenantRepoIn adds a repository of another type to the fixture's tenant.
func seedTenantRepoIn(t *testing.T, f *fixture, repoType string) (uuid.UUID, uuid.UUID) {
	t.Helper()
	var id uuid.UUID
	if err := f.db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1,$2,$3) RETURNING repository_id`,
		f.tenant, "r-"+uuid.NewString()[:8], repoType).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return f.tenant, id
}

func TestSBOMIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}

	otherTenant, otherRepo := seedTenantRepo(t, f.db, "firmware")
	otherArt := seedArtifact(t, f.db, otherTenant, otherRepo, "firmware", "1.0.0")
	if _, err := f.svc.IngestSBOM(ctx, otherTenant, otherArt.ID, cdxDoc(openssl, zlib), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}

	if _, err := f.svc.GetSBOM(ctx, otherTenant, art.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetSBOM across tenants: err = %v", err)
	}
	if _, _, err := f.svc.GetSBOMDocument(ctx, otherTenant, art.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetSBOMDocument across tenants: err = %v", err)
	}
	if _, _, err := f.svc.ListSBOMComponents(ctx, otherTenant, art.ID, "", 10, 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("ListSBOMComponents across tenants: err = %v", err)
	}
	if _, err := f.svc.IngestSBOM(ctx, otherTenant, art.ID, cdxDoc(zlib), SBOMSourceUploaded, "", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("IngestSBOM across tenants: err = %v", err)
	}
	// The victim's SBOM is untouched by the rejected write.
	if sum, err := f.svc.GetSBOM(ctx, f.tenant, art.ID); err != nil || sum.ComponentCount != 1 {
		t.Errorf("victim SBOM changed: %+v, err = %v", sum, err)
	}

	hits, err := f.svc.FindArtifactsByComponent(ctx, f.tenant, "openssl", "", 50)
	if err != nil || len(hits) != 1 || hits[0].ArtifactID != art.ID {
		t.Fatalf("search leaked across tenants: %+v, err = %v", hits, err)
	}
}

func TestFindArtifactsByComponent(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	a1 := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	a2 := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "2.0.0")
	older := `{"type":"library","name":"OpenSSL","version":"1.1.1w","purl":"pkg:generic/openssl@1.1.1w"}`
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, a1.ID, cdxDoc(older, zlib), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, a2.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}

	all, err := f.svc.FindArtifactsByComponent(ctx, f.tenant, "openssl", "", 50)
	if err != nil || len(all) != 2 {
		t.Fatalf("case-insensitive name search: %+v, err = %v", all, err)
	}
	exact, err := f.svc.FindArtifactsByComponent(ctx, f.tenant, "openssl", "1.1.1w", 50)
	if err != nil || len(exact) != 1 || exact[0].ArtifactID != a1.ID || exact[0].ComponentVersion != "1.1.1w" {
		t.Fatalf("version search: %+v, err = %v", exact, err)
	}
	limited, _ := f.svc.FindArtifactsByComponent(ctx, f.tenant, "openssl", "", 1)
	if len(limited) != 1 {
		t.Errorf("limit not applied: %d", len(limited))
	}
	if _, err := f.svc.FindArtifactsByComponent(ctx, f.tenant, "  ", "", 50); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("empty name: err = %v", err)
	}
}

func TestRequireSBOMPolicyGatesDownloadAndOTA(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")

	policy := DefaultPolicy(f.repo)
	policy.RequireSBOM = true
	if err := f.svc.UpsertPolicy(ctx, f.tenant, policy); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.svc.GetPolicy(ctx, f.tenant, f.repo); !p.RequireSBOM {
		t.Fatal("require_sbom was not persisted")
	}

	var pv *PolicyViolationError
	if err := f.svc.CheckDownload(ctx, art); !errors.As(err, &pv) {
		t.Fatalf("download without SBOM: err = %v, want policy violation", err)
	}
	if _, err := f.svc.CreateRelease(ctx, f.tenant, "u", &ReleaseInput{ArtifactID: art.ID}); !errors.As(err, &pv) {
		t.Fatalf("release without SBOM: err = %v, want policy violation", err)
	}

	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.CheckDownload(ctx, art); err != nil {
		t.Fatalf("download with SBOM: %v", err)
	}
	rel, err := f.svc.CreateRelease(ctx, f.tenant, "u", &ReleaseInput{ArtifactID: art.ID})
	if err != nil {
		t.Fatalf("release with SBOM: %v", err)
	}
	if _, err := f.svc.UpdateRollout(ctx, f.tenant, rel.ID, &RolloutAction{Action: "start", Percentage: 100}); err != nil {
		t.Fatal(err)
	}

	offer, _, err := f.svc.CheckForUpdate(ctx, f.tenant, f.repo, "", &DeviceCheck{DeviceID: "d1", CurrentVersion: "0.9.0"})
	if err != nil || offer == nil {
		t.Fatalf("device should be offered the release: offer = %v, err = %v", offer, err)
	}

	// If the SBOM disappears (for example a retention purge), devices must stop being offered the release.
	if _, err := f.db.Exec(`DELETE FROM artifact_sboms WHERE artifact_id = $1`, art.ID); err != nil {
		t.Fatal(err)
	}
	offer, reason, err := f.svc.CheckForUpdate(ctx, f.tenant, f.repo, "", &DeviceCheck{DeviceID: "d2", CurrentVersion: "0.9.0"})
	if err != nil || offer != nil || !strings.Contains(reason, "no SBOM") {
		t.Fatalf("offer = %v, reason = %q, err = %v", offer, reason, err)
	}
}

func TestSBOMNotRequiredByDefault(t *testing.T) {
	f := newFixture(t)
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	if err := f.svc.CheckDownload(context.Background(), art); err != nil {
		t.Fatalf("repositories without a policy must keep serving artifacts: %v", err)
	}
}

func writeFirmwareZip(t *testing.T, entries map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "firmware.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPrepareScanExtractsBundledSBOM(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	path := writeFirmwareZip(t, map[string]string{"image.bin": "\x7fELF", "meta/sbom.cdx.json": string(cdxDoc(openssl, zlib))})

	meta, cleanup, err := f.svc.PrepareScan(ctx, art, path)
	if err != nil {
		t.Fatal(err)
	}
	if meta[sbom.MetaState] != sbom.StateOK || meta[sbom.MetaSource] != SBOMSourceExtracted || meta[sbom.MetaComponents] != 2 {
		t.Fatalf("meta = %+v", meta)
	}
	staged, _ := meta[sbom.MetaPath].(string)
	if _, err := os.Stat(staged); err != nil || !strings.HasPrefix(filepath.Base(staged), sbom.StagePrefix) {
		t.Fatalf("the SBOM must be staged for the scanners: %q (%v)", staged, err)
	}
	if cleanup == nil {
		t.Fatal("a cleanup function is required when a file was staged")
	}
	cleanup()
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatal("cleanup must remove the staged SBOM")
	}

	stored, err := f.svc.GetSBOM(ctx, f.tenant, art.ID)
	if err != nil || stored.Source != SBOMSourceExtracted || stored.SourcePath != "meta/sbom.cdx.json" || stored.ComponentCount != 2 {
		t.Fatalf("stored = %+v, err = %v", stored, err)
	}

	// A second scan reuses the stored SBOM without rewriting it.
	meta2, cleanup2, err := f.svc.PrepareScan(ctx, art, path)
	if err != nil || meta2[sbom.MetaState] != sbom.StateOK {
		t.Fatalf("second scan: meta = %+v, err = %v", meta2, err)
	}
	cleanup2()
	again, _ := f.svc.GetSBOM(ctx, f.tenant, art.ID)
	if again.ID != stored.ID || !again.UpdatedAt.Equal(stored.UpdatedAt) {
		t.Error("repeated scans must not rewrite the stored SBOM")
	}
}

func TestPrepareScanStates(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	t.Run("missing", func(t *testing.T) {
		art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, writeFirmwareZip(t, map[string]string{"image.bin": "x"}))
		if err != nil || cleanup != nil || meta[sbom.MetaState] != sbom.StateMissing {
			t.Fatalf("meta = %+v, cleanup = %v, err = %v", meta, cleanup != nil, err)
		}
	})
	t.Run("invalid", func(t *testing.T) {
		art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.1")
		meta, _, err := f.svc.PrepareScan(ctx, art, writeFirmwareZip(t, map[string]string{"sbom.json": "{nope"}))
		if err != nil || meta[sbom.MetaState] != sbom.StateInvalid || !strings.Contains(meta[sbom.MetaError].(string), "sbom.json") {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
		if _, err := f.svc.GetSBOM(ctx, f.tenant, art.ID); !errors.Is(err, ErrNotFound) {
			t.Error("an invalid bundled SBOM must not be stored")
		}
	})
	t.Run("uploaded SBOM with a raw binary image", func(t *testing.T) {
		art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.2")
		if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(t.TempDir(), "fw.bin")
		_ = os.WriteFile(bin, []byte("\x7fELF raw image"), 0o600)
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, bin)
		if err != nil || meta[sbom.MetaState] != sbom.StateOK || meta[sbom.MetaSource] != SBOMSourceUploaded {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
		cleanup()
	})
	t.Run("generic zip with a bundled SBOM", func(t *testing.T) {
		_, genericRepo := seedTenantRepoIn(t, f, "generic")
		art := seedArtifact(t, f.db, f.tenant, genericRepo, "generic", "1.0.0")
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, writeFirmwareZip(t, map[string]string{
			"lib/a.bin": "x", "inventory.cdx.json": string(cdxDoc(openssl, zlib))}))
		if err != nil || cleanup == nil || meta[sbom.MetaState] != sbom.StateOK || meta[sbom.MetaSource] != SBOMSourceExtracted {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
		cleanup()
	})
	t.Run("generic file with an uploaded SBOM", func(t *testing.T) {
		_, genericRepo := seedTenantRepoIn(t, f, "generic")
		art := seedArtifact(t, f.db, f.tenant, genericRepo, "generic", "1.0.1")
		if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", ""); err != nil {
			t.Fatal(err)
		}
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, writeFirmwareZip(t, map[string]string{"a.bin": "x"}))
		if err != nil || cleanup == nil || meta[sbom.MetaState] != sbom.StateOK || meta[sbom.MetaSource] != SBOMSourceUploaded {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
		cleanup()
	})
	t.Run("generic file without an SBOM", func(t *testing.T) {
		_, genericRepo := seedTenantRepoIn(t, f, "generic")
		art := seedArtifact(t, f.db, f.tenant, genericRepo, "generic", "1.0.2")
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, writeFirmwareZip(t, map[string]string{"a.bin": "x"}))
		if meta != nil || cleanup != nil || err != nil {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
	})
	t.Run("non-embedded artifacts without an SBOM are left alone", func(t *testing.T) {
		_, mavenRepo := seedTenantRepoIn(t, f, "maven")
		art := seedArtifact(t, f.db, f.tenant, mavenRepo, "maven", "1.0.0")
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, "/does/not/matter")
		if meta != nil || cleanup != nil || err != nil {
			t.Fatalf("meta = %+v, err = %v", meta, err)
		}
	})
}

// TestScannerReceivesSBOMContext runs the real preparation step into the real scanner.
func TestScannerReceivesSBOMContext(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	s := scanner.NewFirmwareSBOMScanner()

	scan := func(t *testing.T, version string, files map[string]string) *scanner.ScanResult {
		art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", version)
		path := writeFirmwareZip(t, files)
		meta, cleanup, err := f.svc.PrepareScan(ctx, art, path)
		if err != nil {
			t.Fatal(err)
		}
		if cleanup != nil {
			defer cleanup()
		}
		res, err := s.ScanWithMetadata(ctx, path, "firmware", meta)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	res := scan(t, "1.0.0", map[string]string{"image.bin": "x"})
	if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].ID != "SBOM-MISSING" {
		t.Fatalf("zip without an SBOM: %+v", res.Vulnerabilities)
	}
	res = scan(t, "1.0.1", map[string]string{"sbom.json": "{nope"})
	if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].ID != "SBOM-INVALID" {
		t.Fatalf("zip with a broken SBOM: %+v", res.Vulnerabilities)
	}
	res = scan(t, "1.0.2", map[string]string{"sbom.json": string(cdxDoc(openssl, noVer))})
	found := false
	for _, v := range res.Vulnerabilities {
		found = found || v.ID == "SBOM-INCOMPLETE"
	}
	if !found {
		t.Fatalf("an SBOM with an unversioned component must be flagged: %+v", res.Vulnerabilities)
	}
}
