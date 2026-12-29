package service

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/repository"
)

func TestRetentionPreviewOCIReferrersIntegration(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	var repo, user uuid.UUID
	if err := db.QueryRow(`SELECT repository_id, uploaded_by FROM artifacts WHERE tenant_id=$1 AND artifact_id=$2`, f.tenant, f.artifact).Scan(&repo, &user); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	digest := func(n int) string { return fmt.Sprintf("sha256:%064x", n) }
	push := func(version, checksum, subject string, created time.Time) uuid.UUID {
		t.Helper()
		meta := map[string]interface{}{
			"registry": "native", "artifact_type": "manifest", "manifest_digest": checksum,
			"media_type":   "application/vnd.oci.image.manifest.v1+json",
			"storage_type": "erasure_coded", "storage_id": "docker-manifest-" + checksum, "layer_digests": []string{},
		}
		if subject != "" {
			meta["subject_digest"] = subject
		}
		raw, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		var id uuid.UUID
		if err := db.QueryRow(`
			INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by, metadata, created_at)
			VALUES ($1, $2, 'app', $3, 'docker', 1, $4, $5, $6, $7) RETURNING artifact_id`,
			f.tenant, repo, version, checksum, user, raw, created).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	push("subject", digest(1), "", now)
	referrer := push(digest(2), digest(2), digest(1), now.Add(-48*time.Hour))
	unattached := push(digest(3), digest(3), "", now.Add(-48*time.Hour))

	engine := NewRetentionEngine(repository.NewRetentionRuleRepository(db), nil, nil)
	engine.Now = func() time.Time { return now }
	days := 1
	rule := repository.RetentionRule{RepositoryID: &repo, NamePattern: "app", MaxAgeDays: &days}
	preview, err := engine.Preview(context.Background(), f.tenant, rule)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Matched != 1 || preview.WouldDelete != 1 || len(preview.Sample) != 1 ||
		preview.Sample[0].ArtifactID != unattached || preview.Scope.Named != 2 {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	var kept bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM artifacts WHERE artifact_id=$1 AND tenant_id=$2)`, referrer, f.tenant).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if !kept {
		t.Fatal("preview did not preserve the referrer")
	}
}
