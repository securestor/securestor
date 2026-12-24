package service

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func tenantRows(t *testing.T, db *sql.DB, query string, id uuid.UUID) (n int) {
	t.Helper()
	if err := db.QueryRow(query, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Files go only when the database has accepted the deletion, and the tenant
// goes only when the files are gone.
func TestIntegrationPurgeRemovesContentWithTheTenant(t *testing.T) {
	db := retentionTestDB(t)
	ctx := context.Background()
	due := func() uuid.UUID {
		id := seedRetentionTenant(t, db).tenant
		if _, err := db.Exec(`UPDATE tenants SET status = 'pending_deletion', purge_after = NOW() - INTERVAL '1 minute' WHERE tenant_id = $1`, id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exists := `SELECT count(*) FROM tenants WHERE tenant_id = $1`
	purgedEntries := `SELECT count(*) FROM tenant_audit_log WHERE tenant_id = $1 AND action = 'lifecycle.purged'`

	var removed []uuid.UUID
	fail := map[uuid.UUID]bool{}
	svc := NewTenantManagementService(db)
	hook := func(_ context.Context, id uuid.UUID) error {
		removed = append(removed, id)
		if fail[id] {
			return errors.New("disk is read-only")
		}
		return nil
	}
	svc.SetContentPurge(hook)

	t.Run("files that cannot be removed keep the tenant", func(t *testing.T) {
		id := due()
		fail[id] = true
		if _, errs := svc.PurgeDueTenants(ctx); len(errs) == 0 {
			t.Error("the failure is not reported")
		}
		if tenantRows(t, db, exists, id) != 1 || tenantRows(t, db, purgedEntries, id) != 0 {
			t.Error("the tenant is gone although its files are not")
		}
		delete(fail, id)
		if _, errs := svc.PurgeDueTenants(ctx); len(errs) > 0 {
			t.Fatal(errs)
		}
		if tenantRows(t, db, exists, id) != 0 || tenantRows(t, db, purgedEntries, id) != 1 {
			t.Error("the next run did not purge the tenant")
		}
	})

	t.Run("a deletion the database refuses leaves the files", func(t *testing.T) {
		id := due()
		for _, q := range []string{
			`CREATE TABLE purge_blocker (tenant_id UUID REFERENCES tenants(tenant_id))`,
			`INSERT INTO purge_blocker VALUES ('` + id.String() + `')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		_, errs := svc.PurgeDueTenants(ctx)
		if _, err := db.Exec(`DROP TABLE purge_blocker`); err != nil {
			t.Fatal(err)
		}
		if len(errs) == 0 || slices.Contains(removed, id) {
			t.Errorf("errors %v, files removed: %v", errs, slices.Contains(removed, id))
		}
	})

	t.Run("content left by an earlier version is removed once", func(t *testing.T) {
		old := due()
		if _, errs := NewTenantManagementService(db).PurgeDueTenants(ctx); len(errs) > 0 { // as before: rows only
			t.Fatal(errs)
		}
		if slices.Contains(removed, old) || tenantRows(t, db, exists, old) != 0 {
			t.Fatal("setup: the old purge should delete rows only")
		}
		fail[old] = true
		if _, errs := svc.PurgeDueTenants(ctx); len(errs) == 0 {
			t.Error("the failure is not reported")
		}
		delete(fail, old)
		for i := 0; i < 3; i++ {
			if _, errs := svc.PurgeDueTenants(ctx); len(errs) > 0 {
				t.Fatal(errs)
			}
		}
		calls := 0
		for _, id := range removed {
			if id == old {
				calls++
			}
		}
		if calls != 2 { // the failure and the success
			t.Errorf("content removed %d times, want 2", calls)
		}
	})

	t.Run("other tenants are not touched", func(t *testing.T) {
		id := seedRetentionTenant(t, db).tenant
		if _, errs := svc.PurgeDueTenants(ctx); len(errs) > 0 {
			t.Fatal(errs)
		}
		if slices.Contains(removed, id) || tenantRows(t, db, exists, id) != 1 {
			t.Error("an active tenant was purged")
		}
	})
}
