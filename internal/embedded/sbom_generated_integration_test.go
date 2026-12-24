package embedded

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
)

// Needs TEST_DATABASE_URL (see sbom_integration_test.go) and the migration that allows
// artifact_sboms.source = 'generated'.

func TestStoreGeneratedSBOMAnyTypeAndRefreshes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	_, npmRepo := seedTenantRepoIn(t, f, "npm")
	art := seedArtifact(t, f.db, f.tenant, npmRepo, "npm", "1.0.0")

	sum, err := f.svc.StoreGeneratedSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), "syft@1.18.1")
	if err != nil {
		t.Fatal(err)
	}
	if sum.Source != SBOMSourceGenerated || sum.CreatedBy != "generator:syft@1.18.1" || sum.ComponentCount != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	again, err := f.svc.StoreGeneratedSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl, zlib), "syft@1.18.1")
	if err != nil || again.Source != SBOMSourceGenerated || again.ComponentCount != 2 || again.ID != sum.ID {
		t.Fatalf("refresh = %+v, %v", again, err)
	}
	// The uploaded path stays embedded-only and cannot claim the generated source.
	if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(zlib), SBOMSourceGenerated, "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IngestSBOM(generated) err = %v", err)
	}
}

func TestGeneratedSBOMNeverReplacesSupplierSBOM(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, src := range []string{SBOMSourceUploaded, SBOMSourceExtracted} {
		art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
		if _, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), src, "", ""); err != nil {
			t.Fatal(err)
		}
		kept, err := f.svc.StoreGeneratedSBOM(ctx, f.tenant, art.ID, cdxDoc(zlib, busybox), "syft@1.18.1")
		if err != nil || kept.Source != src || kept.ComponentCount != 1 {
			t.Fatalf("%s: kept = %+v, %v", src, kept, err)
		}
	}

	// A supplier SBOM replaces a generated one.
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	if _, err := f.svc.StoreGeneratedSBOM(ctx, f.tenant, art.ID, cdxDoc(zlib), "syft"); err != nil {
		t.Fatal(err)
	}
	up, err := f.svc.IngestSBOM(ctx, f.tenant, art.ID, cdxDoc(openssl), SBOMSourceUploaded, "", "u")
	if err != nil || up.Source != SBOMSourceUploaded {
		t.Fatalf("upload = %+v, %v", up, err)
	}
}

func TestGeneratedSBOMDoesNotSatisfyRequireSBOM(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	if _, err := f.svc.StoreGeneratedSBOM(ctx, f.tenant, art.ID, cdxDoc(zlib), "syft"); err != nil {
		t.Fatal(err)
	}
	has, err := f.svc.hasSBOM(ctx, f.tenant, art.ID)
	if err != nil || has {
		t.Fatalf("hasSBOM = %v, %v", has, err)
	}
}

func TestStoreGeneratedSBOMIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	art := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0.0")
	if _, err := f.svc.StoreGeneratedSBOM(ctx, uuid.New(), art.ID, cdxDoc(zlib), "syft"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other tenant err = %v", err)
	}
}
