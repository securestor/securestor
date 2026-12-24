package embedded

import (
	"context"
	"testing"
)

// TestSigningStateAndOverviewAgainstSchema records a signature, a failed
// check and a missing one on a repository that requires signatures, and
// checks what the artifact page and the overview report. Needs
// TEST_DATABASE_URL.
func TestSigningStateAndOverviewAgainstSchema(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.db.Exec(`INSERT INTO embedded_trust_policies (repository_id, tenant_id, require_signature, cosign_public_key)
		VALUES ($1, $2, true, '-----BEGIN PUBLIC KEY-----')`, f.repo, f.tenant); err != nil {
		t.Fatal(err)
	}
	pending := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.0")
	bad := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.1")
	missing := seedArtifact(t, f.db, f.tenant, f.repo, "firmware", "1.2")

	if err := f.svc.StoreSignature(ctx, f.tenant, pending.ID, &SignatureMaterial{Bundle: []byte(`{"mediaType":"x"}`)}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`INSERT INTO embedded_artifact_metadata (artifact_id, tenant_id, repository_id, artifact_type,
		signature_status, signature_method, verification_error, signature_material, verified_at)
		VALUES ($1, $2, $3, 'firmware', 'invalid', 'cosign-key', 'signature mismatch', '{"signature":"c2ln"}', now())`,
		bad.ID, f.tenant, f.repo); err != nil {
		t.Fatal(err)
	}

	st, err := f.svc.SignatureState(ctx, pending)
	if err != nil || st.Status != StatusPending || !st.HasSignature || st.SignatureKind != "bundle" || !st.RequireSignature || !st.TrustConfigured {
		t.Fatalf("pending: %+v %v", st, err)
	}
	st, err = f.svc.SignatureState(ctx, bad)
	if err != nil || st.Status != StatusInvalid || st.Error != "signature mismatch" || st.SignatureKind != "signature" || st.VerifiedAt == nil {
		t.Fatalf("invalid: %+v %v", st, err)
	}
	st, err = f.svc.SignatureState(ctx, missing)
	if err != nil || st.Status != StatusUnsigned || st.HasSignature {
		t.Fatalf("unsigned: %+v %v", st, err)
	}

	ov, err := f.svc.SigningOverview(ctx, f.tenant, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.Repositories) != 1 {
		t.Fatalf("repositories %+v", ov.Repositories)
	}
	r := ov.Repositories[0]
	if r.Artifacts != 3 || r.Pending != 1 || r.Invalid != 1 || r.Unsigned != 1 || !r.RequireSignature || !r.TrustConfigured {
		t.Errorf("repository line %+v", r)
	}
	if ov.Totals.Artifacts != 3 || len(ov.Attention) != 2 {
		t.Errorf("totals %+v attention %+v", ov.Totals, ov.Attention)
	}
	for _, a := range ov.Attention {
		if a.ArtifactID == pending.ID {
			t.Error("an artifact waiting for its scan is not yet a problem")
		}
	}
}
