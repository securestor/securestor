package registry

import (
	"bytes"
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
)

// sqlArtifacts keeps files and repositories in memory and artifacts in the database.
type sqlArtifacts struct {
	*memBackend
	sql *SQLBackend
}

func (b sqlArtifacts) FindArtifact(ctx context.Context, repo *models.Repository, name, version string) (*models.Artifact, error) {
	return b.sql.FindArtifact(ctx, repo, name, version)
}
func (b sqlArtifacts) ListRecords(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	return b.sql.ListRecords(ctx, repo, name)
}
func (b sqlArtifacts) SaveArtifact(ctx context.Context, a *models.Artifact) error {
	return b.sql.SaveArtifact(ctx, a)
}
func (b sqlArtifacts) CreateArtifact(ctx context.Context, a *models.Artifact) error {
	return b.sql.CreateArtifact(ctx, a)
}

// onDatabase makes f use the real tables for a new tenant with one repository, for artifacts
// and signing keys. Repositories and files stay in memory.
func onDatabase(t *testing.T, f *fixture, name, typ string) (*sql.DB, *models.Repository) {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := database.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.RunMigrations(db); err != nil {
		t.Fatal(err)
	}
	slug := typ + "-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenantA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenantA) })
	repo := &models.Repository{TenantID: f.tenantA, Name: name, Type: typ, RepositoryType: "local"}
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, $3) RETURNING repository_id`, f.tenantA, name, typ).Scan(&repo.ID); err != nil {
		t.Fatal(err)
	}
	f.mem.repos = []*models.Repository{repo}
	f.principal("key-a:rw").TenantID = f.tenantA
	f.principal("key-a:ro").TenantID = f.tenantA
	f.svc.Backend = sqlArtifacts{f.mem, &SQLBackend{DB: db, Artifacts: service.NewArtifactService(repository.NewArtifactRepository(db), db)}}
	f.svc.SigningKeys = SQLSigningKeys{db}
	return db, repo
}

// The RPM repository on the real tables: packages, channels and what the index says about them.
func TestRPMOnDatabase(t *testing.T) {
	f, _ := rpmFixture(t)
	db, repo := onDatabase(t, f, "pkgs", "rpm")
	f.svc.RPMEntries = SQLRPMIndexEntries{db}
	f.rpm("el9", "hello", "1.0", "x86_64", nil, 201)
	f.rpm("testing", "hello", "1.0", "x86_64", nil, 200)
	f.rpm("el9", "hello", "1.0", "x86_64", map[string]string{"/x": "y"}, 409)
	f.rpm("el9", "other", "2.0", "noarch", nil, 201)
	count := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT COUNT(*) FROM rpm_index_entries WHERE tenant_id = $1`, f.tenantA).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 2 {
		t.Errorf("%d entries, want 2", n)
	}
	repomd := f.getRPM("el9/repodata/repomd.xml")
	f.getRPM("testing/repodata/repomd.xml.asc")

	// A missing entry and one of another file are made again
	if _, err := db.Exec(`DELETE FROM rpm_index_entries WHERE artifact_id = (SELECT artifact_id FROM artifacts WHERE repository_id = $1 AND name = 'hello')`, repo.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE rpm_index_entries SET checksum = 'x', data = 'x' WHERE tenant_id = $1`, f.tenantA); err != nil {
		t.Fatal(err)
	}
	f.svc.rpmIndexes.list = nil
	if got := f.getRPM("el9/repodata/repomd.xml"); got != repomd {
		t.Errorf("index made again:\n%s\nwant\n%s", got, repomd)
	}
	var bad int
	if err := db.QueryRow(`SELECT COUNT(*) FROM rpm_index_entries WHERE tenant_id = $1 AND checksum = 'x'`, f.tenantA).Scan(&bad); err != nil || bad != 0 || count() != 2 {
		t.Errorf("%d old entries of %d, %v", bad, count(), err)
	}
	if _, err := db.Exec(`DELETE FROM artifacts WHERE repository_id = $1`, repo.ID); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("%d entries of deleted packages", n)
	}
}

// The APT repository on the real tables: packages, the suites added to them, and the key.
func TestAPTOnDatabase(t *testing.T) {
	f, _ := aptFixture(t)
	db, repo := onDatabase(t, f, "debs", "apt")

	f.deb("stable/main", "hello", "1.0", "amd64", nil, 201)
	f.deb("testing/main", "hello", "1.0", "amd64", nil, 200)
	f.deb("stable/main", "hello", "1.0", "amd64", map[string]string{"x": "y"}, 409)
	f.deb("stable/main", "other", "2.0", "all", nil, 201)
	packages := f.get("dists/stable/main/binary-amd64/Packages")
	if strings.Count(packages, "Package: ") != 2 || !strings.Contains(packages, "Description: a test\n Longer text.\nFilename: pool/hello/0/hello_1.0_amd64.deb\n") {
		t.Errorf("stable:\n%s", packages)
	}
	if got := f.get("dists/testing/main/binary-amd64/Packages"); strings.Count(got, "Package: ") != 1 {
		t.Errorf("testing:\n%s", got)
	}
	if got := f.get("pool/hello/0/hello_1.0_amd64.deb"); got != string(debtest.Build(debtest.Control("hello", "1.0", "amd64"), nil, "gz")) {
		t.Error("the package was changed")
	}

	// The key stays the same after a restart, and goes with the repository
	key := f.get("key.asc")
	f.svc.signers.Clear()
	if got := f.get("key.asc"); got != key {
		t.Error("another key after a restart")
	}
	var stored []byte
	if err := db.QueryRow(`SELECT private_key FROM repository_signing_keys WHERE repository_id = $1`, repo.ID).Scan(&stored); err != nil || !bytes.HasPrefix(stored, []byte(sealMagicV2)) {
		t.Errorf("stored key %.10q, %v", stored, err)
	}
	if _, err := db.Exec(`DELETE FROM repositories WHERE repository_id = $1`, repo.ID); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM repository_signing_keys WHERE repository_id = $1`, repo.ID).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d keys left, %v", left, err)
	}
}
