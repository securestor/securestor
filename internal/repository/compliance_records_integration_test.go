package repository

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
)

// These tests need a disposable PostgreSQL database; its name must contain "test":
//
//	TEST_DATABASE_URL=postgres://user:pw@localhost:5432/securestor_test?sslmode=disable go test ./internal/repository/
var complianceMigrateOnce sync.Once

func complianceTestDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := database.Open(raw) // as the server does: times are in UTC
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	var migrateErr error
	complianceMigrateOnce.Do(func() { migrateErr = database.RunMigrations(db) })
	if migrateErr != nil {
		t.Fatalf("migrations: %v", migrateErr)
	}
	return db
}

type complianceFixture struct {
	tenant, user, repo uuid.UUID
}

func seedComplianceTenant(t *testing.T, db *sql.DB) complianceFixture {
	t.Helper()
	var f complianceFixture
	slug := "hold-" + uuid.NewString()[:8]
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, slug).Scan(&f.tenant))
	must(db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		f.tenant, slug).Scan(&f.user))
	// A tenant with a hold in force cannot be deleted: release them first.
	t.Cleanup(func() {
		_, _ = db.Exec(`UPDATE legal_holds SET status = 'released', released_by = $2, released_at = NOW(), release_reason = 'test cleanup'
			WHERE tenant_id = $1 AND status IN ('active', 'pending')`, f.tenant, f.user)
		_, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, f.tenant)
	})
	must(db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, $2, 'generic') RETURNING repository_id`,
		f.tenant, slug).Scan(&f.repo))
	return f
}

func seedArtifact(t *testing.T, db *sql.DB, f complianceFixture, name string, size int64) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := db.QueryRow(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by)
		VALUES ($1, $2, $3, '1.0.0', 'generic', $4, 'sha256:test', $5) RETURNING artifact_id`,
		f.tenant, f.repo, name, size, f.user).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func artifactExists(t *testing.T, db *sql.DB, id uuid.UUID) bool {
	t.Helper()
	var ok bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM artifacts WHERE artifact_id = $1)`, id).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// activeArtifactHold places an artifact-scoped hold; it is in force at once.
func activeArtifactHold(t *testing.T, holds *LegalHoldRepository, f complianceFixture, artifacts ...uuid.UUID) uuid.UUID {
	t.Helper()
	id, err := holds.Create(context.Background(), NewLegalHold{
		TenantID: f.tenant, CreatorID: f.user, CaseNumber: "CASE-" + uuid.NewString()[:8], CaseName: "Test case",
		Reason: "litigation", ScopeType: "artifact", ArtifactIDs: artifacts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func secondUser(t *testing.T, db *sql.DB, f complianceFixture) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	name := "second-" + uuid.NewString()[:8]
	if err := db.QueryRow(`INSERT INTO users (tenant_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING user_id`,
		f.tenant, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestLegalHoldLifecycleAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	db := complianceTestDB(t)
	holds := NewLegalHoldRepository(db)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	art := seedArtifact(t, db, a, "held.jar", 10)
	other := secondUser(t, db, a)

	hold := activeArtifactHold(t, holds, a, art)
	got, err := holds.Get(ctx, a.tenant, hold)
	if err != nil || got.Status != "active" || got.ArtifactCount != 1 || len(got.Artifacts) != 1 || got.Artifacts[0].Checksum != "sha256:test" {
		t.Fatalf("placed hold: %+v err %v", got, err)
	}

	// Another tenant can neither edit, release nor see it.
	if err := holds.Update(ctx, b.tenant, hold, LegalHoldChanges{Reason: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant update: %v", err)
	}
	if err := holds.RequestRelease(ctx, b.tenant, hold, b.user, "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant release: %v", err)
	}
	if list, err := holds.List(ctx, b.tenant, "", ""); err != nil || len(list) != 0 {
		t.Fatalf("cross-tenant list: %d holds, err %v", len(list), err)
	}
	if _, err := holds.Get(ctx, b.tenant, hold); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant get: %v", err)
	}

	// The hold blocks every way of destroying the artifact.
	artifacts := NewArtifactRepository(db)
	if err := artifacts.Delete(art); !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("delete of held artifact: %v", err)
	}
	if err := artifacts.DeleteByTenant(art, a.tenant); !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("registry delete of held artifact: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM artifacts WHERE artifact_id = $1`, art); !IsLegalHoldViolation(err) {
		t.Fatalf("the database must refuse a raw delete: %v", err)
	}
	if _, err := db.Exec(`UPDATE artifacts SET checksum = 'sha256:other' WHERE artifact_id = $1`, art); !IsLegalHoldViolation(err) {
		t.Fatalf("the database must refuse replacing the content: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM repositories WHERE repository_id = $1`, a.repo); !IsLegalHoldViolation(err) {
		t.Fatalf("the database must refuse deleting the repository: %v", err)
	}
	if _, err := db.Exec(`UPDATE legal_holds SET status = 'released' WHERE hold_id = $1`, hold); !IsLegalHoldViolation(err) {
		t.Fatalf("a hold must not end without a release: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM legal_holds WHERE hold_id = $1`, hold); !IsLegalHoldViolation(err) {
		t.Fatalf("a hold in force must not be deleted: %v", err)
	}
	// A review date in the past does not end it.
	past := time.Now().Add(-time.Hour)
	if _, err := db.Exec(`UPDATE legal_holds SET end_date = $2 WHERE hold_id = $1`, hold, past); err != nil {
		t.Fatal(err)
	}
	if err := artifacts.Delete(art); !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("delete after the review date: %v", err)
	}
	open, err := holds.OpenForArtifact(ctx, a.tenant, art)
	if err != nil || len(open) != 1 || open[0].Status != "active" {
		t.Fatalf("open holds: %+v err %v", open, err)
	}

	// Two-person release: the asker cannot confirm; someone else can.
	if err := holds.ConfirmRelease(ctx, a.tenant, hold, other); !errors.Is(err, ErrHoldNoReleaseAsked) {
		t.Fatalf("confirm without a request: %v", err)
	}
	if err := holds.RequestRelease(ctx, a.tenant, hold, a.user, "case closed"); err != nil {
		t.Fatal(err)
	}
	if err := holds.RequestRelease(ctx, a.tenant, hold, other, "again"); !errors.Is(err, ErrHoldReleasePending) {
		t.Fatalf("second request: %v", err)
	}
	if err := holds.ConfirmRelease(ctx, a.tenant, hold, a.user); !errors.Is(err, ErrHoldSameReleaser) {
		t.Fatalf("self-confirmed release: %v", err)
	}
	if err := artifacts.Delete(art); !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("a requested release must not lift the hold: %v", err)
	}
	if err := holds.CancelRelease(ctx, a.tenant, hold); err != nil {
		t.Fatal(err)
	}
	if err := holds.RequestRelease(ctx, a.tenant, hold, a.user, "case closed"); err != nil {
		t.Fatal(err)
	}
	if err := holds.ConfirmRelease(ctx, a.tenant, hold, other); err != nil {
		t.Fatal(err)
	}
	got, err = holds.Get(ctx, a.tenant, hold)
	if err != nil || got.Status != "released" || got.Release == nil || got.Release.Reason != "case closed" || got.Release.By.ID != other {
		t.Fatalf("released hold: %+v err %v", got, err)
	}
	if _, err := db.Exec(`UPDATE legal_holds SET status = 'active' WHERE hold_id = $1`, hold); !IsLegalHoldViolation(err) {
		t.Fatalf("a released hold must not be reopened: %v", err)
	}
	if err := artifacts.Delete(art); err != nil {
		t.Fatalf("delete after release: %v", err)
	}
	if err := holds.DeleteRejected(ctx, a.tenant, hold); !errors.Is(err, ErrNotFound) {
		t.Fatalf("released hold must not be deletable through the API: %v", err)
	}
}

func TestLegalHoldScopeMustExist(t *testing.T) {
	ctx := context.Background()
	db := complianceTestDB(t)
	holds := NewLegalHoldRepository(db)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	foreign := seedArtifact(t, db, b, "theirs.jar", 1)
	if _, err := holds.Create(ctx, NewLegalHold{TenantID: a.tenant, CreatorID: a.user, CaseNumber: "X-1", CaseName: "x",
		Reason: "r", ScopeType: "artifact", ArtifactIDs: []uuid.UUID{foreign}}); !errors.Is(err, ErrHoldScopeNotFound) {
		t.Fatalf("hold on another tenant's artifact: %v", err)
	}
	if _, err := holds.Create(ctx, NewLegalHold{TenantID: a.tenant, CreatorID: a.user, CaseNumber: "X-2", CaseName: "x",
		Reason: "r", ScopeType: "repository", RepositoryID: &b.repo}); !errors.Is(err, ErrHoldScopeNotFound) {
		t.Fatalf("hold on another tenant's repository: %v", err)
	}
	if _, err := holds.Create(ctx, NewLegalHold{TenantID: a.tenant, CreatorID: a.user, CaseNumber: "X-3", CaseName: "x",
		Reason: "r", ScopeType: "repository", RepositoryID: &a.repo}); err != nil {
		t.Fatal(err)
	}
	if _, err := holds.Create(ctx, NewLegalHold{TenantID: a.tenant, CreatorID: a.user, CaseNumber: "X-3", CaseName: "x",
		Reason: "r", ScopeType: "tenant"}); !errors.Is(err, ErrHoldCaseExists) {
		t.Fatalf("duplicate case number: %v", err)
	}
	// A repository hold also stops a re-upload replacing a version's content.
	art := seedArtifact(t, db, a, "app.bin", 5)
	if open, err := holds.OpenForArtifact(ctx, a.tenant, art); err != nil || len(open) != 1 || open[0].ScopeType != "repository" {
		t.Fatalf("check of an artifact under a repository hold: %+v %v", open, err)
	}
	if _, err := holds.OpenForArtifact(ctx, a.tenant, foreign); !errors.Is(err, ErrNotFound) {
		t.Fatalf("check of another tenant's artifact: %v", err)
	}
	err := NewArtifactRepository(db).CreateOrUpdate(&models.Artifact{TenantID: a.tenant, RepositoryID: a.repo,
		Name: "app.bin", Version: "1.0.0", Type: "generic", Size: 6, Checksum: "sha256:new"})
	if !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("overwrite of a held version: %v", err)
	}
	_ = art
}

// approvedErasure makes an artifact erasure request as f.user and has a
// second user approve it.
func approvedErasure(t *testing.T, db *sql.DB, erasures *ErasureRepository, f complianceFixture, artifacts ...uuid.UUID) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	id, err := erasures.Create(ctx, NewErasureRequest{
		TenantID: f.tenant, CreatedBy: f.user, RequestType: "gdpr_right_to_erasure",
		DataSubjectID: "subject-1", DataSubjectEmail: "Subject@Example.test", ScopeType: "artifact", ArtifactIDs: artifacts,
		Reason: "subject request", RequestSource: "admin", Priority: "normal",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := erasures.Approve(ctx, f.tenant, id, f.user, "self", nil); !errors.Is(err, ErrErasureSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	if err := erasures.Approve(ctx, f.tenant, id, secondUser(t, db, f), "ok", nil); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestErasureExecutesOnceWithinTenant(t *testing.T) {
	ctx := context.Background()
	db := complianceTestDB(t)
	erasures := NewErasureRepository(db)
	a, b := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	one, two := seedArtifact(t, db, a, "one.jar", 100), seedArtifact(t, db, a, "two.jar", 23)
	keep := seedArtifact(t, db, a, "keep.jar", 7)
	req := approvedErasure(t, db, erasures, a, one, two)

	if _, err := erasures.Execute(ctx, b.tenant, req, b.user, nil); !errors.Is(err, ErrErasureNotExecutable) {
		t.Fatalf("cross-tenant execute: %v", err)
	}

	out, err := erasures.Execute(ctx, a.tenant, req, a.user, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Artifacts) != 2 || out.Bytes != 123 || len(out.ManifestSHA256) != 64 || out.ManifestSHA256 != Manifest(out.Artifacts) {
		t.Fatalf("outcome: %+v", out)
	}
	if artifactExists(t, db, one) || artifactExists(t, db, two) || !artifactExists(t, db, keep) {
		t.Fatal("erasure removed the wrong artifacts")
	}
	if _, err := erasures.Execute(ctx, a.tenant, req, a.user, nil); !errors.Is(err, ErrErasureNotExecutable) {
		t.Fatalf("second execute: %v", err)
	}

	got, err := erasures.Get(ctx, a.tenant, req)
	if err != nil || got.Status != "completed" || got.ArtifactsDeleted != 2 || got.DataSubjectEmail != "" || got.ManifestSHA256 != out.ManifestSHA256 {
		t.Fatalf("request after completion: %+v err %v", got, err)
	}
	certID, err := erasures.IssueCertificate(ctx, a.tenant, req, a.user, []byte(`{"x":1}`),
		CertificateBody{ArtifactsErased: 2, BytesErased: 123, ManifestSHA256: out.ManifestSHA256, DataSubject: out.SubjectRef}, "c2ln", "key")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := erasures.Certificate(ctx, a.tenant, certID)
	if err != nil || cert.ArtifactsErased != 2 || cert.CertificateNumber == "" || cert.ErasureProofHash != out.ManifestSHA256 {
		t.Fatalf("certificate: %+v err %v", cert, err)
	}
	if _, err := erasures.Certificate(ctx, b.tenant, certID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-tenant certificate: %v", err)
	}
	if err := erasures.Audit(ctx, a.tenant, req, "execution_completed", a.user, "", "", []byte(`{}`)); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if err := erasures.Audit(ctx, a.tenant, req, "personal_data_erased", a.user, "", "", []byte(`{}`)); err != nil {
		t.Fatalf("audit of a new action: %v", err)
	}
}

func TestErasureRefusesHeldArtifactsAndRollsBack(t *testing.T) {
	ctx := context.Background()
	db := complianceTestDB(t)
	erasures := NewErasureRepository(db)
	holds := NewLegalHoldRepository(db)
	a := seedComplianceTenant(t, db)
	free, held := seedArtifact(t, db, a, "free.jar", 1), seedArtifact(t, db, a, "held.jar", 1)
	req := approvedErasure(t, db, erasures, a, free, held)
	activeArtifactHold(t, holds, a, held)

	if n, err := erasures.HeldInScope(ctx, a.tenant, "artifact", []uuid.UUID{free, held}, nil, nil, false); err != nil || n != 1 {
		t.Fatalf("held in scope: %d %v", n, err)
	}
	if _, err := erasures.Execute(ctx, a.tenant, req, a.user, nil); !errors.Is(err, ErrUnderLegalHold) {
		t.Fatalf("execute over a hold: %v", err)
	}
	if !artifactExists(t, db, free) || !artifactExists(t, db, held) {
		t.Fatal("a refused erasure must delete nothing")
	}
	if err := erasures.MarkFailed(ctx, a.tenant, req, "under legal hold"); err != nil {
		t.Fatal(err)
	}
	got, err := erasures.Get(ctx, a.tenant, req)
	if err != nil || got.Status != "failed" || got.Error != "under legal hold" {
		t.Fatalf("request after refusal: %+v err %v", got, err)
	}
}

// Erasing a person anonymises their account and removes their sessions;
// their uploads stay unless the request includes them.
func TestErasePerson(t *testing.T) {
	ctx := context.Background()
	db := complianceTestDB(t)
	erasures := NewErasureRepository(db)
	a := seedComplianceTenant(t, db)
	subject := secondUser(t, db, a)
	approver := secondUser(t, db, a)
	art := seedArtifact(t, db, a, "theirs.jar", 5)
	if _, err := db.Exec(`UPDATE artifacts SET uploaded_by = $1 WHERE artifact_id = $2`, subject, art); err != nil {
		t.Fatal(err)
	}
	if _, err := erasures.Create(ctx, NewErasureRequest{TenantID: a.tenant, CreatedBy: subject, RequestType: "manual",
		ScopeType: "user", UserID: &subject, Reason: "x", RequestSource: "admin", Priority: "normal"}); !errors.Is(err, ErrErasureSelf) {
		t.Fatalf("erasing yourself: %v", err)
	}
	id, err := erasures.Create(ctx, NewErasureRequest{TenantID: a.tenant, CreatedBy: a.user, RequestType: "gdpr_right_to_erasure",
		ScopeType: "user", UserID: &subject, Reason: "subject asked", RequestSource: "admin", Priority: "normal"})
	if err != nil {
		t.Fatal(err)
	}
	if err := erasures.Approve(ctx, a.tenant, id, approver, "", nil); err != nil {
		t.Fatal(err)
	}
	out, err := erasures.Execute(ctx, a.tenant, id, approver, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Artifacts) != 0 || !artifactExists(t, db, art) || len(out.PersonalData) == 0 {
		t.Fatalf("person erasure: %+v", out)
	}
	var username, email string
	var active bool
	if err := db.QueryRow(`SELECT username, email, is_active FROM users WHERE user_id = $1`, subject).Scan(&username, &email, &active); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(username, "erased-") || !strings.HasSuffix(email, "@erased.invalid") || active {
		t.Fatalf("account not anonymised: %s %s %v", username, email, active)
	}
}
