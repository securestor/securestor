package registry

import (
	"bytes"
	"context"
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
func (b sqlArtifacts) ListRecords(ctx context.Context, repo *models.Repository) ([]*models.Artifact, error) {
	return b.sql.ListRecords(ctx, repo)
}
func (b sqlArtifacts) SaveArtifact(ctx context.Context, a *models.Artifact) error {
	return b.sql.SaveArtifact(ctx, a)
}
func (b sqlArtifacts) CreateArtifact(ctx context.Context, a *models.Artifact) error {
	return b.sql.CreateArtifact(ctx, a)
}

// The APT repository on the real tables: packages, the suites added to them, and the key.
func TestAPTOnDatabase(t *testing.T) {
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
	f, _ := aptFixture(t)
	slug := "apt-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenantA); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenantA) })
	repo := &models.Repository{TenantID: f.tenantA, Name: "debs", Type: "apt", RepositoryType: "local"}
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'debs', 'apt') RETURNING repository_id`, f.tenantA).Scan(&repo.ID); err != nil {
		t.Fatal(err)
	}
	// Repositories and files stay in memory, the artifacts and the key are in the database
	f.mem.repos = []*models.Repository{repo}
	p := f.principal("key-a:rw")
	p.TenantID = f.tenantA
	f.principal("key-a:ro").TenantID = f.tenantA
	f.svc.Backend = sqlArtifacts{f.mem, &SQLBackend{DB: db, Artifacts: service.NewArtifactService(repository.NewArtifactRepository(db), db)}}
	f.svc.SigningKeys = SQLSigningKeys{db}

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
