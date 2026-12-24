package repository

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func TestDecodeRetentionLogErrors(t *testing.T) {
	for _, raw := range []string{"", "null"} {
		got, err := decodeRetentionLogErrors([]byte(raw))
		if err != nil || got != nil {
			t.Errorf("decode(%q) = %v, %v; want nil, nil", raw, got, err)
		}
	}
	got, err := decodeRetentionLogErrors([]byte(`["disk full","timeout"]`))
	if err != nil || !reflect.DeepEqual(got, []string{"disk full", "timeout"}) {
		t.Errorf("decode = %v, %v", got, err)
	}
	if _, err := decodeRetentionLogErrors([]byte(`{"not":"an array"}`)); err == nil {
		t.Error("want an error for a non-array value")
	}
}

// TestRetentionRepositoryTenantScope checks that another tenant can neither
// read nor change a tenant's retention data by ID.
func TestRetentionRepositoryTenantScope(t *testing.T) {
	db := complianceTestDB(t)
	ctx := context.Background()
	owner, other := seedComplianceTenant(t, db), seedComplianceTenant(t, db)
	artifact := seedArtifact(t, db, owner, "retention-scope", 10)
	repo := NewRetentionRepository(db)

	var logID, alertID, queueID uuid.UUID
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.QueryRow(`INSERT INTO retention_enforcement_logs (tenant_id, triggered_by, errors, duration_ms)
		VALUES ($1, 'manual', '["boom"]', 12) RETURNING log_id`, owner.tenant).Scan(&logID))
	must(db.QueryRow(`INSERT INTO retention_alerts (tenant_id, alert_type, severity, title, description)
		VALUES ($1, 'expiring', 'low', 't', 'd') RETURNING alert_id`, owner.tenant).Scan(&alertID))
	must(db.QueryRow(`INSERT INTO deletion_queue (tenant_id, artifact_id, scheduled_by, reason, scheduled_at)
		VALUES ($1, $2, 'test', 'test', NOW()) RETURNING queue_id`, owner.tenant, artifact).Scan(&queueID))

	// The owner sees its log, with the JSONB errors decoded
	l, err := repo.GetEnforcementLog(ctx, owner.tenant, logID)
	if err != nil {
		t.Fatalf("owner GetEnforcementLog: %v", err)
	}
	if !reflect.DeepEqual(l.Errors, []string{"boom"}) || l.DurationMs != 12 {
		t.Errorf("log = %+v", l)
	}
	if _, err := repo.GetEnforcementLog(ctx, other.tenant, logID); !errors.Is(err, ErrNotFound) {
		t.Errorf("other tenant GetEnforcementLog err = %v, want ErrNotFound", err)
	}
	if logs, total, err := repo.ListEnforcementLogs(ctx, other.tenant, 10, 0); err != nil || total != 0 || len(logs) != 0 {
		t.Errorf("other tenant ListEnforcementLogs = %d rows, total %d, err %v", len(logs), total, err)
	}

	for name, op := range map[string]func(tenant uuid.UUID) error{
		"AcknowledgeAlert": func(tn uuid.UUID) error { return repo.AcknowledgeAlert(ctx, tn, alertID) },
		"ResolveAlert":     func(tn uuid.UUID) error { return repo.ResolveAlert(ctx, tn, alertID) },
		"CancelDeletion":   func(tn uuid.UUID) error { return repo.CancelDeletion(ctx, tn, queueID) },
	} {
		if err := op(other.tenant); !errors.Is(err, ErrNotFound) {
			t.Errorf("other tenant %s err = %v, want ErrNotFound", name, err)
		}
		if err := op(owner.tenant); err != nil {
			t.Errorf("owner %s: %v", name, err)
		}
	}

	items, total, err := repo.ListDeletionQueue(ctx, owner.tenant, "", 10, 0)
	if err != nil || total != 1 || len(items) != 1 || items[0].Status != "cancelled" || items[0].ArtifactName != "retention-scope" {
		t.Errorf("owner ListDeletionQueue = %+v, total %d, err %v", items, total, err)
	}
}
