package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/registry"
)

const (
	backfillSubject = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	backfillOther   = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type referrerFixture struct {
	*removalFixture
	service *registry.Service
	sealer  registry.Sealer
}

func newReferrerFixture(t *testing.T, encrypted bool) *referrerFixture {
	t.Helper()
	f := newRemovalFixture(t)
	t.Setenv("REPLICATION_BUCKETS", "")
	f.blobs.SetDatabase(nil)
	var sealer registry.Sealer
	if encrypted {
		sealer = &registry.EnvelopeSealer{Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient())}
	}
	return &referrerFixture{removalFixture: f, sealer: sealer,
		service: &registry.Service{Backend: registry.WithVirtual(&registry.SQLBackend{DB: f.db, Blobs: f.blobs}), Sealer: sealer}}
}

func (f *referrerFixture) dockerRepo() uuid.UUID {
	r := f.repo()
	f.exec("UPDATE repositories SET type = 'docker' WHERE repository_id = $1", r)
	return r
}

func backfillManifestBytes(subject string) []byte {
	return []byte(fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":2},"layers":[],"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":1}}`, backfillDigest([]byte("{}")), subject))
}

func backfillIndexBytes(children ...string) []byte {
	descriptors := make([]map[string]any, 0, len(children))
	for _, d := range children {
		descriptors = append(descriptors, map[string]any{"digest": d, "mediaType": "application/vnd.oci.image.manifest.v1+json", "size": len(backfillManifestBytes(backfillSubject))})
	}
	body, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": descriptors})
	if err != nil {
		panic(err)
	}
	return body
}

func fallbackTag(subject string) string { return "sha256-" + strings.TrimPrefix(subject, "sha256:") }
func backfillDigest(body []byte) string { return "sha256:" + digestOf(string(body)) }

func (f *referrerFixture) putManifest(repo uuid.UUID, digest string, body []byte) {
	f.t.Helper()
	var r io.Reader = bytes.NewReader(body)
	if f.sealer != nil {
		var err error
		r, err = f.sealer.SealStream(f.ctx, f.tenant, r)
		if err != nil {
			f.t.Fatal(err)
		}
	}
	if _, err := f.blobs.Put(f.ctx, f.tenant.String(), repo.String(), "docker-manifest-"+strings.TrimPrefix(digest, "sha256:"), r); err != nil {
		f.t.Fatal(err)
	}
}

func (f *referrerFixture) register(tenant, repo uuid.UUID, name, version, digest string, subject *string) uuid.UUID {
	f.t.Helper()
	meta := map[string]any{"registry": "native", "artifact_type": "manifest", "storage_id": "docker-manifest-" + strings.TrimPrefix(digest, "sha256:"), "manifest_digest": digest, "keep": "me"}
	if subject != nil {
		meta["subject_digest"] = *subject
	}
	j, err := json.Marshal(meta)
	if err != nil {
		f.t.Fatal(err)
	}
	var id uuid.UUID
	f.scan(&id, `INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, metadata)
		VALUES ($1, $2, $3, $4, 'docker', 1, $5, $6::jsonb) RETURNING artifact_id`,
		tenant, repo, name, version, digest, string(j))
	return id
}

func (f *referrerFixture) manifest(repo uuid.UUID, name, version string, body []byte) (uuid.UUID, string) {
	f.t.Helper()
	d := backfillDigest(body)
	f.putManifest(repo, d, body)
	if version == "" {
		version = d
	}
	return f.register(f.tenant, repo, name, version, d, nil), d
}

func (f *referrerFixture) index(repo uuid.UUID, name, version string, descriptors ...string) uuid.UUID {
	f.t.Helper()
	id, _ := f.manifest(repo, name, version, backfillIndexBytes(descriptors...))
	return id
}

func (f *referrerFixture) subject(id uuid.UUID) string {
	f.t.Helper()
	var v string
	f.scan(&v, `SELECT COALESCE(metadata->>'subject_digest', '') || '/' || COALESCE(metadata->>'keep', '') FROM artifacts WHERE artifact_id = $1`, id)
	return v
}

func (f *referrerFixture) runBackfill() registry.ReferrerBackfill {
	f.t.Helper()
	r, err := f.service.BackfillReferrerSubjects(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func TestReferrerBackfillPlainAndEncrypted(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) {
			f := newReferrerFixture(t, encrypted)
			repo := f.dockerRepo()
			id, digest := f.manifest(repo, "app", "", backfillManifestBytes(backfillSubject))
			f.index(repo, "app", fallbackTag(backfillSubject), digest)
			other, otherDigest := f.manifest(repo, "other", "", backfillManifestBytes(backfillOther))
			f.index(repo, "other", "ordinary", otherDigest)
			result := f.runBackfill()
			if result.Recorded != 1 || result.State != "scan_finished" || f.subject(id) != backfillSubject+"/me" || f.subject(other) != "/me" {
				t.Fatalf("result %+v, subject %q, ordinary %q", result, f.subject(id), f.subject(other))
			}
		})
	}
}

func TestReferrerBackfillNamespaceAndDuplicate(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo, otherRepo := f.dockerRepo(), f.dockerRepo()
	id, d := f.manifest(repo, "app", "", backfillManifestBytes(backfillSubject))
	tag := f.register(f.tenant, repo, "app", "referrer-tag", d, nil)
	foreignName := f.register(f.tenant, repo, "other", d, d, nil)
	foreignRepo := f.register(f.tenant, otherRepo, "app", d, d, nil)
	var otherTenant, otherTenantRepo uuid.UUID
	slug := "referrer-" + uuid.NewString()[:8]
	f.scan(&otherTenant, "INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id", slug)
	t.Cleanup(func() { _, _ = f.db.Exec("DELETE FROM tenants WHERE tenant_id = $1", otherTenant) })
	f.scan(&otherTenantRepo, "INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'docker') RETURNING repository_id", otherTenant, slug)
	foreignTenant := f.register(otherTenant, otherTenantRepo, "app", d, d, nil)
	f.index(repo, "app", fallbackTag(backfillSubject), d, d)
	result := f.runBackfill()
	if result.Recorded != 2 || result.State != "scan_finished" {
		t.Fatalf("result %+v", result)
	}
	for _, k := range []uuid.UUID{id, tag} {
		if f.subject(k) != backfillSubject+"/me" {
			t.Fatalf("record %s: %q", k, f.subject(k))
		}
	}
	for _, k := range []uuid.UUID{foreignName, foreignRepo, foreignTenant} {
		if f.subject(k) != "/me" {
			t.Fatalf("foreign record %s changed: %q", k, f.subject(k))
		}
	}
	again := f.runBackfill()
	if again.Recorded != 0 || again.AlreadySet != 2 {
		t.Fatalf("repeated result %+v", again)
	}
}

func TestReferrerBackfillConflict(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo := f.dockerRepo()
	body := backfillManifestBytes(backfillSubject)
	d := backfillDigest(body)
	f.putManifest(repo, d, body)
	conflict := backfillOther
	id := f.register(f.tenant, repo, "app", d, d, &conflict)
	f.index(repo, "app", fallbackTag(backfillSubject), d)
	result := f.runBackfill()
	if result.Recorded != 0 || result.Conflict != 1 || result.State != "finished_with_warnings" || f.subject(id) != backfillOther+"/me" {
		t.Fatalf("result %+v, subject %q", result, f.subject(id))
	}
}

func TestReferrerBackfillCancelAndResume(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo := f.dockerRepo()
	a, aDigest := f.manifest(repo, "app", "", backfillManifestBytes(backfillSubject))
	b, bDigest := f.manifest(repo, "app", "", backfillManifestBytes(backfillOther))
	f.index(repo, "app", fallbackTag(backfillSubject), aDigest, bDigest)
	// Hold the second row while the first can be recorded; the index order
	// makes cancellation after one recorded row deterministic.
	tx, err := f.db.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked uuid.UUID
	if err := tx.QueryRowContext(f.ctx, "SELECT artifact_id FROM artifacts WHERE artifact_id = $1 FOR UPDATE", b).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(database.WithSystemScope(context.Background()))
	defer cancel()
	type result struct {
		out registry.ReferrerBackfill
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := f.service.BackfillReferrerSubjects(ctx)
		done <- result{out, err}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for f.subject(a) != backfillSubject+"/me" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if f.subject(a) != backfillSubject+"/me" {
		cancel()
		t.Fatal("first record was not processed")
	}
	cancel()
	select {
	case r := <-done:
		if r.err == nil || r.out.State != "incomplete" || r.out.Recorded != 1 {
			t.Fatalf("interrupted result %+v, %v", r.out, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("backfill did not stop")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if f.subject(b) != "/me" {
		t.Fatal("second record was changed after cancellation")
	}
	again := f.runBackfill()
	if again.Recorded != 1 || again.AlreadySet != 1 || f.subject(b) != backfillOther+"/me" {
		t.Fatalf("resume result %+v; subject %q", again, f.subject(b))
	}
	if final := f.runBackfill(); final.Recorded != 0 || final.AlreadySet != 2 {
		t.Fatalf("third scan %+v", final)
	}
}

func TestReferrerBackfillLockBusy(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo := f.dockerRepo()
	id, d := f.manifest(repo, "app", "", backfillManifestBytes(backfillSubject))
	f.index(repo, "app", fallbackTag(backfillSubject), d)
	conn, err := f.db.Conn(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Same dedicated lock as registry.referrerBackfillLockKey.
	const lock int64 = 0x5EC0_0030
	if _, err := conn.ExecContext(f.ctx, "SELECT pg_advisory_lock($1)", lock); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(f.ctx, "SELECT pg_advisory_unlock($1)", lock)
	result := f.runBackfill()
	if result.State != "not_run_lock_busy" || result.Recorded != 0 || f.subject(id) != "/me" {
		t.Fatalf("locked result %+v, subject %q", result, f.subject(id))
	}
}

func TestReferrerBackfillWarnings(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo := f.dockerRepo()
	absent := backfillDigest([]byte("absent"))
	absentID := f.register(f.tenant, repo, "app", absent, absent, nil)
	wrong := backfillDigest([]byte("expected"))
	f.putManifest(repo, wrong, []byte("different"))
	wrongID := f.register(f.tenant, repo, "app", wrong, wrong, nil)
	noSubjectID, noSubject := f.manifest(repo, "app", "", []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`))
	noRecord := backfillDigest([]byte("no-record"))
	mismatchID, mismatch := f.manifest(repo, "app", "", backfillManifestBytes(backfillOther))
	f.index(repo, "app", fallbackTag(backfillSubject), absent, wrong, noSubject, noRecord, mismatch)
	result := f.runBackfill()
	if result.State != "finished_with_warnings" || result.Unreadable != 1 || result.DigestMismatch != 1 ||
		result.NoSubject != 1 || result.NoRecord != 1 || result.TagMismatch != 1 || result.Recorded != 1 {
		t.Fatalf("warning result %+v", result)
	}
	for _, id := range []uuid.UUID{absentID, wrongID, noSubjectID} {
		if f.subject(id) != "/me" {
			t.Fatalf("unverified artifact %s changed", id)
		}
	}
	if f.subject(mismatchID) != backfillOther+"/me" {
		t.Fatalf("actual subject not recorded: %q", f.subject(mismatchID))
	}
}

func TestReferrerBackfillIndexIntegrity(t *testing.T) {
	f := newReferrerFixture(t, false)
	repo := f.dockerRepo()
	invalidID, invalidDigest := f.manifest(repo, "bad-index", "", backfillManifestBytes(backfillSubject))
	expectedIndex := backfillIndexBytes(invalidDigest)
	indexDigest := backfillDigest(expectedIndex)
	// A stored index at the expected path is not evidence if its bytes no
	// longer match the recorded checksum.
	f.putManifest(repo, indexDigest, backfillIndexBytes())
	f.register(f.tenant, repo, "bad-index", fallbackTag(backfillSubject), indexDigest, nil)

	validID, validDigest := f.manifest(repo, "cached-index", "", backfillManifestBytes(backfillOther))
	indexID := f.index(repo, "cached-index", fallbackTag(backfillOther), validDigest)
	// The cached list must never hide a child in the verified index itself.
	f.exec(`UPDATE artifacts SET metadata = metadata || jsonb_build_object('child_digests', '[]'::jsonb) WHERE artifact_id = $1`, indexID)
	result := f.runBackfill()
	if result.State != "finished_with_warnings" || result.DigestMismatch != 1 || result.Recorded != 1 {
		t.Fatalf("index integrity result %+v", result)
	}
	if f.subject(invalidID) != "/me" || f.subject(validID) != backfillOther+"/me" {
		t.Fatalf("bad index child %q, verified index child %q", f.subject(invalidID), f.subject(validID))
	}
}

// Without its key service the scan cannot read encrypted manifests; it says
// that another scan may, and that scan records them.
func TestReferrerBackfillAfterKeyServiceOutage(t *testing.T) {
	f := newReferrerFixture(t, true)
	repo := f.dockerRepo()
	id, d := f.manifest(repo, "app", "", backfillManifestBytes(backfillSubject))
	f.index(repo, "app", fallbackTag(backfillSubject), d)
	f.service.Sealer = nil
	if out := f.runBackfill(); out.State != "finished_with_warnings" || out.ReadErrors == 0 || f.subject(id) != "/me" {
		t.Fatalf("during the outage %+v, subject %q", out, f.subject(id))
	}
	f.service.Sealer = f.sealer
	if out := f.runBackfill(); out.State != "scan_finished" || out.ReadErrors != 0 || out.Recorded != 1 || f.subject(id) != backfillSubject+"/me" {
		t.Fatalf("after the outage %+v, subject %q", out, f.subject(id))
	}
}
