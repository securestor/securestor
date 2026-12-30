package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/lib/pq"
)

// applyRepeatable runs the repeatable statements and protects the tenant
// tables. It runs at every start, while other servers are working, so it
// must not lock tables that need no change.
func applyRepeatable(ctx context.Context, conn *sql.Conn, stmts []string) error {
	for i, stmt := range stmts {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("repeatable step %d failed: %w\nSQL: %s", i, err, stmt)
		}
		if i == 0 { // the function that the policies use
			if err := protectTenantTables(ctx, conn); err != nil {
				return err
			}
		}
	}
	return nil
}

// Tables with a column "tenant_id UUID" whose tenant isolation is missing or
// is not exactly the one that protectTenantTables creates.
const unprotectedTenantTables = `
	SELECT c.relname
	FROM pg_class c
	JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND a.atttypid = 'uuid'::regtype AND NOT a.attisdropped
	WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind IN ('r', 'p')
	  AND c.relname NOT IN ('tenants', 'tenant_rls_config')
	  AND NOT (c.relrowsecurity AND c.relforcerowsecurity AND EXISTS (
		SELECT 1 FROM pg_policy p
		WHERE p.polrelid = c.oid AND p.polname = 'tenant_isolation' AND p.polcmd = '*' AND p.polpermissive AND p.polroles = '{0}'
		  AND pg_get_expr(p.polqual, c.oid) = 'app_rls_allows(tenant_id)'
		  AND pg_get_expr(p.polwithcheck, c.oid) = 'app_rls_allows(tenant_id)'))
	ORDER BY c.relname`

// protectTenantTables puts row-level security on every tenant table that does
// not have it. Each table is changed in a transaction of its own: it is never
// without a policy in between, and no two tables are locked at once, which
// could deadlock with the running servers.
func protectTenantTables(ctx context.Context, conn *sql.Conn) error {
	rows, err := conn.QueryContext(ctx, unprotectedTenantTables)
	if err != nil {
		return fmt.Errorf("check tenant isolation: %w", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return fmt.Errorf("check tenant isolation: %w", err)
		}
		tables = append(tables, t)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("check tenant isolation: %w", err)
	}
	rows.Close()

	for _, table := range tables {
		name := pq.QuoteIdentifier(table)
		err := retryLocks(ctx, func() error {
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			for _, stmt := range []string{
				// Requests for the table queue up behind a waiting lock
				`SET LOCAL lock_timeout = '2s'`,
				`ALTER TABLE ` + name + ` ENABLE ROW LEVEL SECURITY`,
				`ALTER TABLE ` + name + ` FORCE ROW LEVEL SECURITY`,
				`DROP POLICY IF EXISTS tenant_isolation ON ` + name,
				`CREATE POLICY tenant_isolation ON ` + name + ` USING (app_rls_allows(tenant_id)) WITH CHECK (app_rls_allows(tenant_id))`,
			} {
				if _, err := tx.ExecContext(ctx, stmt); err != nil {
					return err
				}
			}
			return tx.Commit()
		})
		if err != nil {
			return fmt.Errorf("tenant isolation of table %s: %w", table, err)
		}
	}
	return nil
}

const lockAttempts = 30

// retryLocks runs fn, which must be one transaction, again when it lost
// against other transactions: a deadlock or a lock timeout.
func retryLocks(ctx context.Context, fn func() error) error {
	for attempt := 1; ; attempt++ {
		err := fn()
		var pqErr *pq.Error
		if err == nil || !errors.As(err, &pqErr) || (pqErr.Code != "40P01" && pqErr.Code != "55P03") || attempt == lockAttempts {
			return err
		}
		slog.WarnContext(ctx, "the database is busy, trying the schema change again", "component", "migrate", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(min(time.Duration(attempt)*200*time.Millisecond, 3*time.Second)):
		}
	}
}
