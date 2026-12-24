package database

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/google/uuid"
)

// Row-level security (RLS) is the database-side backstop for tenant isolation.
//
// Every tenant-owned table gets a policy built on app_rls_allows(tenant_id):
//   - app.bypass_rls = 'on'   -> allowed (platform jobs such as purge)
//   - app.tenant_id is set    -> only rows of that tenant
//   - neither is set          -> allowed while tenant_rls_config.strict is false (rollout mode),
//     denied once strict is true.
//
// Settings are transaction-local (set_config(..., true)) so pooled connections never leak scope.

// ScopeToTenant restricts the rest of tx to one tenant's rows.
func ScopeToTenant(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID.String()); err != nil {
		return fmt.Errorf("set tenant scope: %w", err)
	}
	return nil
}

// BypassTenantScope lets tx see all tenants. Use only for platform-level operations.
func BypassTenantScope(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.bypass_rls', 'on', true)`); err != nil {
		return fmt.Errorf("set rls bypass: %w", err)
	}
	return nil
}

// WithTenant runs fn in a transaction scoped to tenantID and commits when fn succeeds.
func WithTenant(ctx context.Context, db *sql.DB, tenantID uuid.UUID, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := ScopeToTenant(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// RLSTable describes the isolation state of one tenant-owned table.
type RLSTable struct {
	Table     string `json:"table"`
	Enabled   bool   `json:"rls_enabled"`
	Forced    bool   `json:"rls_forced"`
	HasPolicy bool   `json:"has_policy"`
}

// RLSStatus is the platform-wide isolation report.
type RLSStatus struct {
	Strict      bool       `json:"strict"`
	Tables      []RLSTable `json:"tables"`
	Protected   int        `json:"protected"`
	Unprotected []string   `json:"unprotected"`
	// RequestScope is true when connections follow the request's tenant.
	RequestScope bool `json:"request_scope"`
	// UnscopedStatements counts statements run without a tenant or system
	// scope since this replica started. Turn strict mode on only once it
	// stays flat under normal load: strict mode denies those statements.
	UnscopedStatements int64 `json:"unscoped_statements"`
}

// GetRLSStatus reports which tenant-owned tables are protected.
func GetRLSStatus(ctx context.Context, db *sql.DB) (*RLSStatus, error) {
	st := &RLSStatus{Unprotected: []string{}, RequestScope: RequestScopeEnabled(), UnscopedStatements: UnscopedStatements()}
	if err := db.QueryRowContext(ctx, `SELECT strict FROM tenant_rls_config WHERE id = 1`).Scan(&st.Strict); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		       EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = c.relname AND p.policyname = 'tenant_isolation')
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
		WHERE c.relkind = 'r' AND c.relname <> 'tenants'
		  AND EXISTS (SELECT 1 FROM information_schema.columns col
		              WHERE col.table_schema = 'public' AND col.table_name = c.relname
		                AND col.column_name = 'tenant_id' AND col.data_type = 'uuid')
		ORDER BY c.relname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t RLSTable
		if err := rows.Scan(&t.Table, &t.Enabled, &t.Forced, &t.HasPolicy); err != nil {
			return nil, err
		}
		st.Tables = append(st.Tables, t)
		if t.Enabled && t.Forced && t.HasPolicy {
			st.Protected++
		} else {
			st.Unprotected = append(st.Unprotected, t.Table)
		}
	}
	return st, rows.Err()
}

// SetRLSStrict switches strict mode. In strict mode, unscoped queries on tenant tables see nothing.
func SetRLSStrict(ctx context.Context, db *sql.DB, strict bool) error {
	_, err := db.ExecContext(ctx, `UPDATE tenant_rls_config SET strict = $1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`, strict)
	return err
}
