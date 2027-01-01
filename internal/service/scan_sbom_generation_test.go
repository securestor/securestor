package service

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
)

const sbomTestDoc = `{"bomFormat":"CycloneDX","specVersion":"1.5",
 "metadata":{"tools":{"components":[{"name":"syft","version":"1.18.1"}]}},
 "components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`

type sbomRunner struct {
	out   string
	err   error
	block bool
}

func (r sbomRunner) Run(ctx context.Context, _ string, _, _ []string, stdout, _ io.Writer) error {
	if r.block {
		<-ctx.Done()
		return ctx.Err()
	}
	_, _ = io.WriteString(stdout, r.out)
	return r.err
}

type fakeSBOMStore struct {
	tenant, artifact uuid.UUID
	generator        string
	data             []byte
	current          *embedded.SBOMSummary // returned instead of the stored document when set
	err              error
}

func (f *fakeSBOMStore) StoreGeneratedSBOM(_ context.Context, tenantID, artifactID uuid.UUID, data []byte, generator string) (*embedded.SBOMSummary, error) {
	f.tenant, f.artifact, f.generator, f.data = tenantID, artifactID, generator, data
	if f.err != nil {
		return nil, f.err
	}
	if f.current != nil {
		return f.current, nil
	}
	doc, err := sbom.Parse(data)
	if err != nil {
		return nil, err
	}
	return &embedded.SBOMSummary{ID: uuid.New(), Source: embedded.SBOMSourceGenerated, SHA256: doc.SHA256}, nil
}

func (f *fakeSBOMStore) GetSBOMDocument(context.Context, uuid.UUID, uuid.UUID) (*embedded.SBOMSummary, []byte, error) {
	return nil, nil, embedded.ErrNotFound
}

func sbomTestService(t *testing.T, r sbom.Runner, cfg func(*sbom.GeneratorConfig), store GeneratedSBOMStore) *ScanService {
	t.Helper()
	exe, err := os.Executable() // any absolute executable path; the fake runner never runs it
	if err != nil {
		t.Fatal(err)
	}
	c := sbom.GeneratorConfig{Enabled: true, Binary: exe, Timeout: 5 * time.Second, TempDir: t.TempDir()}
	if cfg != nil {
		cfg(&c)
	}
	s := &ScanService{sbomGen: sbom.NewGenerator(c, r)}
	if store != nil {
		s.SetGeneratedSBOMStore(store)
	}
	return s
}

func sbomTestArtifact(t *testing.T) (*models.Artifact, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "artifact-1-1")
	if err := os.WriteFile(p, []byte{0x1f, 0x8b, 8, 0}, 0o600); err != nil {
		t.Fatal(err)
	}
	return &models.Artifact{ID: uuid.New(), TenantID: uuid.New(), Name: "lodash", Type: "npm",
		Metadata: map[string]interface{}{"original_filename": "lodash-4.17.21.tgz"}}, p
}

func TestSBOMGenerationStoresTenantScoped(t *testing.T) {
	store := &fakeSBOMStore{}
	s := sbomTestService(t, sbomRunner{out: sbomTestDoc}, nil, store)
	art, path := sbomTestArtifact(t)

	out := s.startSBOMGeneration(context.Background(), art, path, "").wait()
	if out["status"] != sbom.GenStatusGenerated || out["generator"] != "syft" || out["generator_version"] != "1.18.1" ||
		out["components"] != 1 || len(out["sha256"].(string)) != 64 || out["generated_at"] == "" || out["sbom_id"] == nil {
		t.Fatalf("outcome = %v", out)
	}
	if store.tenant != art.TenantID || store.artifact != art.ID || store.generator != "syft@1.18.1" || string(store.data) != sbomTestDoc {
		t.Fatalf("store got tenant=%s artifact=%s generator=%q", store.tenant, store.artifact, store.generator)
	}
}

func TestSBOMGenerationKeepsCustomerSBOM(t *testing.T) {
	store := &fakeSBOMStore{current: &embedded.SBOMSummary{ID: uuid.New(), Source: embedded.SBOMSourceUploaded, SHA256: "x"}}
	s := sbomTestService(t, sbomRunner{out: sbomTestDoc}, nil, store)
	art, path := sbomTestArtifact(t)
	out := s.startSBOMGeneration(context.Background(), art, path, "").wait()
	if out["status"] != sbom.GenStatusKeptExisting || out["current_source"] != embedded.SBOMSourceUploaded {
		t.Fatalf("outcome = %v", out)
	}
}

func TestSBOMGenerationFailuresAreRecordedNotFatal(t *testing.T) {
	art, path := sbomTestArtifact(t)
	cases := map[string]struct {
		runner sbom.Runner
		cfg    func(*sbom.GeneratorConfig)
		store  GeneratedSBOMStore
		want   string
	}{
		"disabled":    {sbomRunner{out: sbomTestDoc}, func(c *sbom.GeneratorConfig) { c.Enabled = false }, &fakeSBOMStore{}, sbom.GenStatusDisabled},
		"no store":    {sbomRunner{out: sbomTestDoc}, nil, nil, sbom.GenStatusSkipped},
		"missing bin": {sbomRunner{out: sbomTestDoc}, func(c *sbom.GeneratorConfig) { c.Binary = "/nonexistent/syft" }, &fakeSBOMStore{}, sbom.GenStatusUnavailable},
		"timeout":     {sbomRunner{block: true}, func(c *sbom.GeneratorConfig) { c.Timeout = 50 * time.Millisecond }, &fakeSBOMStore{}, sbom.GenStatusTimeout},
		"too large":   {sbomRunner{out: sbomTestDoc}, func(c *sbom.GeneratorConfig) { c.MaxOutputBytes = 32 }, &fakeSBOMStore{}, sbom.GenStatusTooLarge},
		"tool error":  {sbomRunner{err: errors.New("exit status 1")}, nil, &fakeSBOMStore{}, sbom.GenStatusFailed},
		"empty":       {sbomRunner{out: `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`}, nil, &fakeSBOMStore{}, sbom.GenStatusEmpty},
		"store error": {sbomRunner{out: sbomTestDoc}, nil, &fakeSBOMStore{err: errors.New("db down")}, sbom.GenStatusStoreFailed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := sbomTestService(t, tc.runner, tc.cfg, tc.store)
			out := s.startSBOMGeneration(context.Background(), art, path, "").wait()
			if out["status"] != tc.want {
				t.Fatalf("outcome = %v, want status %s", out, tc.want)
			}
			if tc.want != sbom.GenStatusDisabled && out["error"] == nil {
				t.Fatalf("no error recorded: %v", out)
			}
		})
	}
}

func TestSBOMGenerationPrefersCdxgenOutput(t *testing.T) {
	store := &fakeSBOMStore{}
	cdx := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(cdx, []byte(sbomTestDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	// The runner would fail: the cdxgen document must be used without running syft.
	s := sbomTestService(t, sbomRunner{err: errors.New("must not run")}, nil, store)
	art, path := sbomTestArtifact(t)
	out := s.startSBOMGeneration(context.Background(), art, path, cdx).wait()
	if out["status"] != sbom.GenStatusGenerated || out["generator"] != sbom.ToolCdxgen || store.generator != sbom.ToolCdxgen {
		t.Fatalf("outcome = %v generator=%q", out, store.generator)
	}
}
