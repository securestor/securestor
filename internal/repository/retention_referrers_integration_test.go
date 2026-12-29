package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func referrerDigest(n int) string { return fmt.Sprintf("sha256:%064x", n) }

func pushRetentionManifest(t *testing.T, db *sql.DB, f complianceFixture, name, version, digest, subject string, created time.Time, children ...string) uuid.UUID {
	t.Helper()
	meta := map[string]interface{}{
		"registry": "native", "artifact_type": "manifest", "manifest_digest": digest,
		"media_type":   "application/vnd.oci.image.manifest.v1+json",
		"storage_type": "erasure_coded", "storage_id": "docker-manifest-" + digest, "layer_digests": []string{},
	}
	if subject != "" {
		meta["subject_digest"] = subject
	}
	if len(children) > 0 {
		meta["child_digests"] = children
		meta["media_type"] = "application/vnd.oci.image.index.v1+json"
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := db.QueryRow(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by, metadata, created_at)
		VALUES ($1, $2, $3, $4, 'docker', 1, $5, $6, $7, $8) RETURNING artifact_id`,
		f.tenant, f.repo, name, version, digest, f.user, raw, created).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func oldReferrerRule(f complianceFixture) RetentionRule {
	days := 1
	return RetentionRule{RepositoryID: &f.repo, MaxAgeDays: &days, NamePattern: "app"}
}

func expectRetentionVersions(t *testing.T, rules *RetentionRuleRepository, f complianceFixture, rule RetentionRule, now time.Time, want ...string) {
	t.Helper()
	candidates, err := rules.Candidates(context.Background(), f.tenant, rule, now)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(candidates))
	for _, c := range candidates {
		got = append(got, c.Version)
	}
	sort.Strings(got)
	want = append([]string{}, want...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("versions: got %v, want %v", got, want)
	}
}

func deleteRetentionManifest(t *testing.T, rules *RetentionRuleRepository, f complianceFixture, id uuid.UUID, wantProtected bool) {
	t.Helper()
	_, err := rules.DeleteCandidate(context.Background(), f.tenant, Candidate{ArtifactID: id, RepositoryID: f.repo})
	if wantProtected {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("protected version: got %v, want ErrNotFound", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
}

func TestRetentionKeepsOCIReferrersIntegration(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	rules := NewRetentionRuleRepository(db)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	d := referrerDigest
	push := func(version, digest, subject string, age time.Time, children ...string) uuid.UUID {
		return pushRetentionManifest(t, db, f, "app", version, digest, subject, age, children...)
	}

	// One subject stored both under a tag and under its digest. The attached
	// index also has a platform and is itself the subject of a referrer.
	subjectTag := push("subject", d(1), "", old)
	subjectDigest := push(d(1), d(1), "", old)
	referrer := push(d(2), d(2), d(1), old)
	index := push(d(3), d(3), d(1), old, d(4))
	push(d(4), d(4), "", old)
	push(d(5), d(5), d(3), old)
	push("tagged-referrer", d(6), d(1), old)
	push(d(7), d(7), d(8), old)
	push(d(9), d(9), d(8), now.Add(-time.Hour))

	rule := oldReferrerRule(f)
	expectRetentionVersions(t, rules, f, rule, now, "subject", d(1), "tagged-referrer", d(7))

	// Dependents do not occupy version slots in the preview. The recent
	// unmatched manifest still has the usual creation-time grace period.
	scope, err := rules.Scope(context.Background(), f.tenant, rule, now)
	if err != nil {
		t.Fatal(err)
	}
	if scope.InRepository != 5 || scope.OldEnough != 4 {
		t.Fatalf("unexpected rule scope: %+v", scope)
	}

	deleteRetentionManifest(t, rules, f, referrer, true)
	deleteRetentionManifest(t, rules, f, index, true)

	// Removing a single subject record changes nothing while another remains.
	deleteRetentionManifest(t, rules, f, subjectTag, false)
	expectRetentionVersions(t, rules, f, rule, now, d(1), "tagged-referrer", d(7))
	deleteRetentionManifest(t, rules, f, subjectDigest, false)
	expectRetentionVersions(t, rules, f, rule, now, d(2), d(3), "tagged-referrer", d(7))

	// Descendants are evaluated normally after their own subject disappears.
	deleteRetentionManifest(t, rules, f, index, false)
	expectRetentionVersions(t, rules, f, rule, now, d(2), d(4), d(5), "tagged-referrer", d(7))
}

func TestRetentionOCIReferrersWithFallbackIntegration(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	rules := NewRetentionRuleRepository(db)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	d := referrerDigest

	pushRetentionManifest(t, db, f, "app", "subject", d(10), "", now.Add(-24*time.Hour))
	pushRetentionManifest(t, db, f, "app", d(11), d(11), d(10), old)
	fallbackTag := "sha256-" + strings.TrimPrefix(d(10), "sha256:")
	pushRetentionManifest(t, db, f, "app", d(14), d(14), "", old)
	fallback := pushRetentionManifest(t, db, f, "app", fallbackTag, d(12), "", old, d(11), d(14))
	pushRetentionManifest(t, db, f, "app", "previous", d(13), "", old)

	keep := 1
	rule := RetentionRule{RepositoryID: &f.repo, KeepLatest: &keep, NamePattern: "app"}
	expectRetentionVersions(t, rules, f, rule, now, "previous", fallbackTag)
	deleteRetentionManifest(t, rules, f, fallback, false)
	expectRetentionVersions(t, rules, f, rule, now, "previous", d(14))
}

func TestRetentionOCIReferrersStayWithinImageIntegration(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	otherTenant := seedComplianceTenant(t, db)
	otherRepo := f
	if err := db.QueryRow(`INSERT INTO repositories (tenant_id, name, type) VALUES ($1, 'second', 'docker') RETURNING repository_id`, f.tenant).Scan(&otherRepo.repo); err != nil {
		t.Fatal(err)
	}
	rules := NewRetentionRuleRepository(db)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	d := referrerDigest

	// The same content may be used independently in other image namespaces.
	// These are ordinary records owned by separate repositories and tenants.
	pushRetentionManifest(t, db, otherTenant, "app", "subject", d(20), "", old)
	pushRetentionManifest(t, db, otherRepo, "app", "subject", d(20), "", old)
	pushRetentionManifest(t, db, f, "other", "subject", d(20), "", old)
	// A regular record with the same checksum is not an image manifest.
	if _, err := db.Exec(`
		INSERT INTO artifacts (tenant_id, repository_id, name, version, type, size, checksum, uploaded_by, created_at)
		VALUES ($1, $2, 'app', 'other-artifact', 'generic', 1, $3, $4, $5)`,
		f.tenant, f.repo, d(20), f.user, now); err != nil {
		t.Fatal(err)
	}
	pushRetentionManifest(t, db, f, "app", d(21), d(21), d(20), old)
	expectRetentionVersions(t, rules, f, oldReferrerRule(f), now, d(21))
}

func TestRetentionRechecksOCIReferrerIntegration(t *testing.T) {
	db := complianceTestDB(t)
	f := seedComplianceTenant(t, db)
	rules := NewRetentionRuleRepository(db)
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	d := referrerDigest

	referrer := pushRetentionManifest(t, db, f, "app", d(30), d(30), d(31), old)
	expectRetentionVersions(t, rules, f, oldReferrerRule(f), now, d(30))

	// A normal subject upload can arrive between an evaluation and its delete.
	pushRetentionManifest(t, db, f, "app", "subject", d(31), "", now)
	deleteRetentionManifest(t, rules, f, referrer, true)
	expectRetentionVersions(t, rules, f, oldReferrerRule(f), now)
	var kept bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM artifacts WHERE artifact_id=$1 AND tenant_id=$2)`, referrer, f.tenant).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if !kept {
		t.Fatal("referrer no longer exists")
	}
}
