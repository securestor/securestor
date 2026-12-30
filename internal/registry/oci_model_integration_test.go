package registry

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/scanworkflow"
)

func (b sqlArtifacts) SetModelFormat(ctx context.Context, a *models.Artifact, format string) error {
	return b.sql.SetModelFormat(ctx, a, format)
}

// A model from before models were recognised is recorded when it is scanned. From then on the
// workflows for models cover it, and those for Docker images do not.
func TestOlderModelsAreRecorded(t *testing.T) {
	f := newFixture(t)
	db, repo := onDatabase(t, f, "containers", "docker")
	ctx := context.Background()
	body := f.modelManifest("application/vnd.cncf.model.config.v1+json")
	f.expect(f.do("PUT", "/v2/containers/llm/manifests/1", "key-a:rw", bytes.NewReader(body)), http.StatusCreated)
	if _, err := db.Exec(`UPDATE artifacts SET metadata = metadata - 'oci_model' WHERE tenant_id = $1`, f.tenantA); err != nil {
		t.Fatal(err)
	}
	find := func() *models.Artifact {
		a, err := f.svc.Backend.FindArtifact(ctx, repo, "llm", "1")
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	covered := func(typ string) int {
		c, err := scanworkflow.NewStore(db).Candidates(ctx, f.tenantA, scanworkflow.Scope{ArtifactTypes: []string{typ}, Tags: []string{}}, false, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range c {
			if got.Type != typ {
				t.Errorf("candidate type %q, want %q", got.Type, typ)
			}
		}
		return len(c)
	}
	a := find()
	if d, m := covered("docker"), covered("model"); d != 1 || m != 0 {
		t.Errorf("before: %d docker, %d model", d, m)
	}
	if got := f.svc.ScanType(ctx, a); got != "model" {
		t.Fatalf("scan type %q", got)
	}
	if got := find(); scanworkflow.SubjectOf(got).Type != "model" || got.Type != "docker" || got.Metadata["layer_digests"] == nil {
		t.Errorf("recorded %q, %v", got.Type, got.Metadata)
	}
	if d, m := covered("docker"), covered("model"); d != 0 || m != 1 {
		t.Errorf("after: %d docker, %d model", d, m)
	}
	// The tag moved while the scan ran: the record is of other content
	stale := *a
	stale.Checksum = sha256Digest([]byte("other"))
	if err := f.svc.Backend.SetModelFormat(ctx, &stale, "ollama"); err != nil {
		t.Fatal(err)
	}
	if got := find().Metadata[models.MetaOCIModel]; got != "modelpack" {
		t.Errorf("format %v", got)
	}
}
