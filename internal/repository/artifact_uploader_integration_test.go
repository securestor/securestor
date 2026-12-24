package repository

import (
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
)

// The uploader is recorded, so erasing a person's uploads finds them.
func TestArtifactKeepsItsUploader(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	second := secondUser(t, db, f)
	repo := NewArtifactRepository(db)
	put := func(checksum string, by *string) string {
		t.Helper()
		a := &models.Artifact{TenantID: f.tenant, RepositoryID: f.repo, Name: "app.bin", Version: "1", Type: "generic", Size: 1, Checksum: checksum, UploadedBy: by}
		if err := repo.CreateOrUpdate(a); err != nil {
			t.Fatal(err)
		}
		var got *string
		if err := db.QueryRow(`SELECT uploaded_by::text FROM artifacts WHERE artifact_id = $1`, a.ID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if (got == nil) != (a.UploadedBy == nil) || (got != nil && *got != *a.UploadedBy) {
			t.Errorf("returned uploader %v, stored %v", a.UploadedBy, got)
		}
		if got == nil {
			return ""
		}
		return *got
	}
	first, other, gone, junk := f.user.String(), second.String(), uuid.NewString(), "system"
	for _, step := range []struct {
		name, checksum string
		by             *string
		want           string
	}{
		{"first upload", "sha256:1", &first, first},
		{"same content again keeps the uploader", "sha256:1", &other, first},
		{"new content is the new uploader's", "sha256:2", &other, other},
		{"anonymous new content has none", "sha256:3", nil, ""},
		{"same content fills in a missing uploader", "sha256:3", &first, first},
		{"deleted account", "sha256:4", &gone, ""},
		{"not a user ID", "sha256:5", &junk, ""},
	} {
		if got := put(step.checksum, step.by); got != step.want {
			t.Errorf("%s: %q, want %q", step.name, got, step.want)
		}
	}
}
