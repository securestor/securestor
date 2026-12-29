package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

func TestComplianceFromScan(t *testing.T) {
	clean, threat := &models.MalwareResults{}, &models.MalwareResults{ThreatsFound: 2}
	failed := &models.MalwareResults{ScanCoverage: models.ScanCoverage{Status: models.ScanTypeFailed}}
	for name, tc := range map[string]struct {
		vulns   *models.VulnerabilityResults
		malware *models.MalwareResults
		status  string
		score   int
		ok      bool
	}{
		"nothing checked":          {nil, clean, "", 0, false},
		"malware only":             {nil, threat, "non-compliant", 0, true},
		"malware, no other flaws":  {&models.VulnerabilityResults{}, threat, "non-compliant", 0, true},
		"clean":                    {&models.VulnerabilityResults{}, clean, "compliant", 100, true},
		"malware scan failed":      {&models.VulnerabilityResults{}, failed, "review", 100, true},
		"failed, critical finding": {&models.VulnerabilityResults{Critical: 1}, failed, "non-compliant", 60, true},
		"no malware scan":          {&models.VulnerabilityResults{}, nil, "compliant", 100, true},
	} {
		status, score, detail, ok := ComplianceFromScan(tc.vulns, tc.malware)
		if status != tc.status || score != tc.score || ok != tc.ok {
			t.Errorf("%s: %s %d %v", name, status, score, ok)
		}
		if len(detail) > 50 { // compliance_audits.security_scan
			t.Errorf("%s: detail too long: %q", name, detail)
		}
	}
}

// Secret properties survive a restart, never rest in plain text, and leave
// no trace in the property history.
func TestSensitiveProperties(t *testing.T) {
	db := retentionTestDB(t)
	f := seedRetentionTenant(t, db)
	ctx := database.WithTenantScope(context.Background(), f.tenant)
	kms := encrypt.NewMockKMSClient()
	start := func() *PropertyService { // a new process with the same KMS
		return NewPropertyService(repository.NewPropertyRepository(db), encrypt.NewEncryptionService(kms), "test-key")
	}
	var user uuid.UUID
	if err := db.QueryRow(`SELECT uploaded_by FROM artifacts WHERE artifact_id = $1`, f.artifact).Scan(&user); err != nil {
		t.Fatal(err)
	}
	const secret = "hunter2-s3cret"
	reveal := func(id uuid.UUID) string {
		t.Helper()
		p, err := start().GetProperty(ctx, f.tenant, id, true)
		if err != nil {
			t.Fatalf("read after restart: %v", err)
		}
		return p.Value
	}
	inPlain := func(id uuid.UUID) (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT (SELECT count(*) FROM artifact_properties WHERE id = $1 AND (value LIKE '%s3cret%' OR encrypted_value LIKE '%s3cret%'))
			+ (SELECT count(*) FROM property_audit_log WHERE property_id = $1 AND (old_value LIKE '%s3cret%' OR new_value LIKE '%s3cret%'))`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	yes, no := true, false

	p, err := start().CreateProperty(ctx, f.tenant, f.artifact, &models.CreatePropertyRequest{Key: "ci.token", Value: secret, IsSensitive: true}, user)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Value, "s3cret") || !p.Masked {
		t.Errorf("created property is not masked: %+v", p)
	}
	if got := reveal(p.ID); got != secret {
		t.Errorf("after restart: %q", got)
	}
	if masked, _ := start().GetProperty(ctx, f.tenant, p.ID, false); masked.Value != maskedValue {
		t.Errorf("masked read: %q", masked.Value)
	}
	list, _, err := start().GetPropertiesByArtifact(ctx, f.tenant, f.artifact, 10, 0, false)
	if err != nil || len(list) != 1 || list[0].Value != secret {
		t.Errorf("list: %+v %v", list, err)
	}
	if n := inPlain(p.ID); n != 0 {
		t.Errorf("secret stored in plain text in %d places", n)
	}

	// An existing plain property becomes a secret, without a new value
	q, err := start().CreateProperty(ctx, f.tenant, f.artifact, &models.CreatePropertyRequest{Key: "ci.pass", Value: secret}, user)
	if err != nil {
		t.Fatal(err)
	}
	if q, err = start().UpdateProperty(ctx, f.tenant, q.ID, &models.UpdatePropertyRequest{IsSensitive: &yes}, user); err != nil || q.Value != maskedValue {
		t.Fatalf("mark sensitive: %+v %v", q, err)
	}
	if n := inPlain(q.ID); n != 0 {
		t.Errorf("marking sensitive left the plain value in %d places", n)
	}
	if got := reveal(q.ID); got != secret {
		t.Errorf("value lost when marked sensitive: %q", got)
	}
	if q, err = start().UpdateProperty(ctx, f.tenant, q.ID, &models.UpdatePropertyRequest{IsSensitive: &no}, user); err != nil || q.Value != secret {
		t.Errorf("no longer sensitive: %+v %v", q, err)
	}

	// Left in plain text by an earlier release: sealed at start
	if _, err := db.Exec(`UPDATE artifact_properties SET is_sensitive = true WHERE id = $1`, q.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := start().SealPlaintext(context.Background()); err != nil || n < 1 {
		t.Fatalf("seal: %d %v", n, err)
	}
	if n := inPlain(q.ID); n != 0 {
		t.Errorf("still in plain text in %d places", n)
	}
	if got := reveal(q.ID); got != secret {
		t.Errorf("sealed value: %q", got)
	}

	// A sealed value copied to another property does not open there
	if _, err := db.Exec(`UPDATE artifact_properties a SET encrypted_value = b.encrypted_value, nonce = b.nonce FROM artifact_properties b
		WHERE a.id = $1 AND b.id = $2`, q.ID, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := start().GetProperty(ctx, f.tenant, q.ID, true); err == nil {
		t.Error("a value sealed for another property was opened")
	}

	// Encrypted by a release that kept its key in memory: says so, accepts a new value
	if _, err := db.Exec(`UPDATE artifact_properties SET encryption_algorithm = 'AES-256-GCM' WHERE id = $1`, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := start().GetProperty(ctx, f.tenant, p.ID, true); !errors.Is(err, ErrPropertyUnreadable) {
		t.Errorf("lost key: %v", err)
	}
	again := "new-value"
	if _, err := start().UpdateProperty(ctx, f.tenant, p.ID, &models.UpdatePropertyRequest{Value: &again}, user); err != nil {
		t.Fatal(err)
	}
	if got := reveal(p.ID); got != again {
		t.Errorf("replaced value: %q", got)
	}
}
