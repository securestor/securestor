package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/securestor/securestor/internal/tenantpolicy"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
)

// Tenant lifecycle states. A purged tenant no longer has a row, only audit tombstones.
const (
	TenantStatusActive          = "active"
	TenantStatusSuspended       = "suspended"
	TenantStatusPendingDeletion = "pending_deletion"
)

const (
	DefaultDeletionGraceDays = 30
	MinDeletionGraceDays     = 1
	MaxDeletionGraceDays     = 365
	maxExportArtifacts       = 50000
)

var (
	ErrInvalidTransition = errors.New("invalid lifecycle transition")
	ErrTenantNotFound    = errors.New("tenant not found")
	ErrReasonRequired    = errors.New("a reason of at least 10 characters is required")
	// ErrTenantUnderLegalHold: a tenant whose content is under a legal hold
	// cannot be scheduled for deletion or purged until every hold is released.
	ErrTenantUnderLegalHold = errors.New("the organization has legal holds in force; release them before deleting it")
)

// tenantHasLegalHold reports whether a hold in force covers any of the
// tenant's content.
func tenantHasLegalHold(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...interface{}) *sql.Row
}, tenantID uuid.UUID) (bool, error) {
	var held bool
	err := q.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM legal_holds WHERE tenant_id = $1 AND status IN ('active', 'pending'))`, tenantID).Scan(&held)
	return held, err
}

// lifecycleTransitions lists the allowed state changes.
var lifecycleTransitions = map[string][]string{
	TenantStatusActive:          {TenantStatusSuspended, TenantStatusPendingDeletion},
	TenantStatusSuspended:       {TenantStatusActive, TenantStatusPendingDeletion},
	TenantStatusPendingDeletion: {TenantStatusActive},
}

// CanTransitionTenant reports whether a tenant may move from one status to another.
func CanTransitionTenant(from, to string) bool {
	for _, s := range lifecycleTransitions[from] {
		if s == to {
			return true
		}
	}
	return false
}

// TenantLifecycle is the lifecycle view of a tenant.
type TenantLifecycle struct {
	TenantID            uuid.UUID  `json:"tenant_id"`
	Status              string     `json:"status"`
	SuspendedAt         *time.Time `json:"suspended_at,omitempty"`
	SuspensionReason    string     `json:"suspension_reason,omitempty"`
	DeletionRequestedAt *time.Time `json:"deletion_requested_at,omitempty"`
	PurgeAfter          *time.Time `json:"purge_after,omitempty"`
}

// LifecycleActor identifies who performed a lifecycle action.
type LifecycleActor struct {
	UserID *uuid.UUID
	IP     string
}

type statusCacheEntry struct {
	status  string
	expires time.Time
}

// tenantStatusCache bounds how stale a status can be on any instance. Local changes invalidate it immediately.
var tenantStatusCache sync.Map

const tenantStatusTTL = 5 * time.Second

// GetTenantStatus returns the tenant's lifecycle status, cached briefly.
func (s *TenantManagementService) GetTenantStatus(ctx context.Context, tenantID uuid.UUID) (string, error) {
	if v, ok := tenantStatusCache.Load(tenantID); ok {
		if e := v.(statusCacheEntry); time.Now().Before(e.expires) {
			return e.status, nil
		}
	}
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT status FROM tenants WHERE tenant_id = $1`, tenantID).Scan(&status)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrTenantNotFound
		}
		return "", err
	}
	tenantStatusCache.Store(tenantID, statusCacheEntry{status, time.Now().Add(tenantStatusTTL)})
	return status, nil
}

// GetTenantLifecycle returns the full lifecycle record.
func (s *TenantManagementService) GetTenantLifecycle(ctx context.Context, tenantID uuid.UUID) (*TenantLifecycle, error) {
	var l TenantLifecycle
	var susp, del, purge sql.NullTime
	var reason sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT tenant_id, status, suspended_at, suspension_reason, deletion_requested_at, purge_after
		 FROM tenants WHERE tenant_id = $1`, tenantID).Scan(&l.TenantID, &l.Status, &susp, &reason, &del, &purge)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTenantNotFound
		}
		return nil, err
	}
	if susp.Valid {
		l.SuspendedAt = &susp.Time
	}
	if del.Valid {
		l.DeletionRequestedAt = &del.Time
	}
	if purge.Valid {
		l.PurgeAfter = &purge.Time
	}
	l.SuspensionReason = reason.String
	return &l, nil
}

// ChangeTenantStatus moves a tenant to a new status, atomically with an audit record.
// graceDays only applies to pending_deletion.
func (s *TenantManagementService) ChangeTenantStatus(ctx context.Context, tenantID uuid.UUID, to, reason string, graceDays int, actor LifecycleActor) (*TenantLifecycle, error) {
	reason = strings.TrimSpace(reason)
	if to != TenantStatusActive && len(reason) < 10 {
		return nil, ErrReasonRequired
	}
	if to == TenantStatusPendingDeletion {
		if graceDays == 0 {
			graceDays = DefaultDeletionGraceDays
		}
		if graceDays < MinDeletionGraceDays || graceDays > MaxDeletionGraceDays {
			return nil, fmt.Errorf("grace_days must be between %d and %d", MinDeletionGraceDays, MaxDeletionGraceDays)
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var from string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tenants WHERE tenant_id = $1 FOR UPDATE`, tenantID).Scan(&from)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTenantNotFound
		}
		return nil, err
	}
	if !CanTransitionTenant(from, to) {
		return nil, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, from, to)
	}
	if to == TenantStatusPendingDeletion {
		held, err := tenantHasLegalHold(ctx, tx, tenantID)
		if err != nil {
			return nil, err
		}
		if held {
			return nil, ErrTenantUnderLegalHold
		}
	}

	switch to {
	case TenantStatusSuspended:
		_, err = tx.ExecContext(ctx,
			`UPDATE tenants SET status = $1, is_active = false, suspended_at = CURRENT_TIMESTAMP, suspension_reason = $2,
			 updated_at = CURRENT_TIMESTAMP WHERE tenant_id = $3`, to, reason, tenantID)
	case TenantStatusPendingDeletion:
		_, err = tx.ExecContext(ctx,
			`UPDATE tenants SET status = $1, is_active = false, deletion_requested_at = CURRENT_TIMESTAMP,
			 deletion_requested_by = $2, purge_after = CURRENT_TIMESTAMP + make_interval(days => $3),
			 suspension_reason = $4, updated_at = CURRENT_TIMESTAMP WHERE tenant_id = $5`,
			to, actor.UserID, graceDays, reason, tenantID)
	default: // reactivate or cancel deletion
		_, err = tx.ExecContext(ctx,
			`UPDATE tenants SET status = $1, is_active = true, suspended_at = NULL, suspension_reason = NULL,
			 deletion_requested_at = NULL, deletion_requested_by = NULL, purge_after = NULL,
			 updated_at = CURRENT_TIMESTAMP WHERE tenant_id = $2`, to, tenantID)
	}
	if err != nil {
		return nil, err
	}

	details, _ := json.Marshal(map[string]interface{}{"from": from, "to": to, "reason": reason, "grace_days": graceDays})
	if _, err = tx.ExecContext(ctx,
		`INSERT INTO tenant_audit_log (tenant_id, actor_user_id, actor_is_super_admin, action, ip_address, details)
		 VALUES ($1, $2, true, $3, $4, $5)`,
		tenantID, actor.UserID, "lifecycle."+to, actor.IP, details); err != nil {
		return nil, fmt.Errorf("record lifecycle audit: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	tenantStatusCache.Delete(tenantID)
	return s.GetTenantLifecycle(ctx, tenantID)
}

// PurgeHook removes data held outside the database (stored files). It runs when the tenant's rows
// are deleted but not yet committed: an error keeps the tenant, and the next run starts over. It
// must therefore accept that some or all of the data is already gone.
type PurgeHook func(ctx context.Context, tenantID uuid.UUID) error

// PurgeDueTenants permanently deletes tenants whose grace period has ended. It is safe to run
// on several instances at once: each tenant row is claimed with SKIP LOCKED.
func (s *TenantManagementService) PurgeDueTenants(ctx context.Context) (purged int, errs []error) {
	ctx = database.WithSystemScope(ctx)
	if err := s.removeLeftContent(ctx); err != nil {
		errs = append(errs, err)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT tenant_id FROM tenants WHERE status = $1 AND purge_after IS NOT NULL AND purge_after <= CURRENT_TIMESTAMP LIMIT 20`,
		TenantStatusPendingDeletion)
	if err != nil {
		return 0, append(errs, err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()

	for _, id := range ids {
		ok, err := s.purgeTenant(ctx, id)
		if err != nil {
			errs = append(errs, fmt.Errorf("purge tenant %s: %w", id, err))
			continue
		}
		if ok {
			purged++
		}
	}
	return purged, errs
}

func (s *TenantManagementService) purgeTenant(ctx context.Context, id uuid.UUID) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := database.BypassTenantScope(ctx, tx); err != nil {
		return false, err
	}

	var name, slug string
	err = tx.QueryRowContext(ctx,
		`SELECT name, slug FROM tenants WHERE tenant_id = $1 AND status = $2 AND purge_after <= CURRENT_TIMESTAMP
		 FOR UPDATE SKIP LOCKED`, id, TenantStatusPendingDeletion).Scan(&name, &slug)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // cancelled, already purged, or claimed by another instance
	}
	if err != nil {
		return false, err
	}

	// A hold placed during the grace period keeps the tenant: its content
	// must be preserved. The deletion waits until every hold is released.
	held, err := tenantHasLegalHold(ctx, tx, id)
	if err != nil {
		return false, err
	}
	if held {
		return false, fmt.Errorf("tenant %s: %w", id, ErrTenantUnderLegalHold)
	}

	details, _ := json.Marshal(map[string]interface{}{"name": name, "slug": slug, "content_removed": s.purgeContent != nil})
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tenant_audit_log (tenant_id, actor_is_super_admin, action, details) VALUES ($1, true, 'lifecycle.purged', $2)`,
		id, details); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenants WHERE tenant_id = $1`, id); err != nil {
		return false, err
	}
	// Last, when the database has accepted the deletion: files cannot be brought back
	if s.purgeContent != nil {
		if err := s.purgeContent(ctx, id); err != nil {
			return false, fmt.Errorf("remove stored content: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	tenantStatusCache.Delete(id)
	return true, nil
}

// removeLeftContent removes the stored content of tenants whose purge did not:
// versions before December 2026 deleted only the database rows. The permanent
// tenant audit log says which tenants were purged, so nothing is guessed from
// what is found in the storage.
func (s *TenantManagementService) removeLeftContent(ctx context.Context) error {
	if s.purgeContent == nil {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT DISTINCT l.tenant_id FROM tenant_audit_log l
		WHERE l.action = 'lifecycle.purged' AND COALESCE(l.details->>'content_removed', '') <> 'true'
		  AND NOT EXISTS (SELECT 1 FROM tenants t WHERE t.tenant_id = l.tenant_id)
		  AND NOT EXISTS (SELECT 1 FROM tenant_audit_log d
		                  WHERE d.tenant_id = l.tenant_id AND d.action = 'lifecycle.content_removed')`)
	if err != nil {
		return fmt.Errorf("find content left by earlier purges: %w", err)
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		err := s.purgeContent(ctx, id)
		if err == nil {
			_, err = s.db.ExecContext(ctx,
				`INSERT INTO tenant_audit_log (tenant_id, actor_is_super_admin, action) VALUES ($1, true, 'lifecycle.content_removed')`, id)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("content of purged tenant %s: %w", id, err))
			continue
		}
		slog.InfoContext(ctx, "content left by an earlier purge removed", "component", "tenant", "tenant_id", id)
	}
	return errors.Join(errs...)
}

// TenantExport is a portable copy of a tenant's data. Credentials and secrets are excluded.
type TenantExport struct {
	ExportedAt        time.Time                   `json:"exported_at"`
	Tenant            map[string]interface{}      `json:"tenant"`
	Settings          interface{}                 `json:"settings"`
	Users             []map[string]interface{}    `json:"users"`
	Repositories      []map[string]interface{}    `json:"repositories"`
	Artifacts         []map[string]interface{}    `json:"artifacts"`
	ArtifactsTruncate bool                        `json:"artifacts_truncated"`
	SettingsHistory   []tenantpolicy.HistoryEntry `json:"settings_history"`
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
}

func queryMaps(ctx context.Context, db queryer, query string, args ...interface{}) ([]map[string]interface{}, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	out := []map[string]interface{}{}
	for rows.Next() {
		vals := make([]interface{}, len(cols))
		ptrs := make([]interface{}, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		m := make(map[string]interface{}, len(cols))
		for i, c := range cols {
			if b, ok := vals[i].([]byte); ok {
				m[c] = string(b)
			} else {
				m[c] = vals[i]
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ExportTenant collects the tenant's metadata for hand-over before deletion.
func (s *TenantManagementService) ExportTenant(ctx context.Context, tenantID uuid.UUID) (*TenantExport, error) {
	meta, err := queryMaps(ctx, s.db,
		`SELECT tenant_id, name, slug, description, contact_email, plan, max_users, max_repositories, status, created_at
		 FROM tenants WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	if len(meta) == 0 {
		return nil, ErrTenantNotFound
	}

	exp := &TenantExport{ExportedAt: time.Now().UTC(), Tenant: meta[0]}

	// One read-only, tenant-scoped transaction so row-level security applies to the export.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := database.ScopeToTenant(ctx, tx, tenantID); err != nil {
		return nil, err
	}

	policies := tenantpolicy.NewService(s.db)
	if doc, err := policies.Get(ctx, tenantID); err == nil {
		exp.Settings = doc
	}
	if exp.Users, err = queryMaps(ctx, tx,
		`SELECT user_id, username, email, first_name, last_name, is_active, created_at
		 FROM users WHERE tenant_id = $1 ORDER BY created_at`, tenantID); err != nil {
		return nil, err
	}
	if exp.Repositories, err = queryMaps(ctx, tx,
		`SELECT repository_id, name, type, description, status, created_at
		 FROM repositories WHERE tenant_id = $1 ORDER BY name`, tenantID); err != nil {
		return nil, err
	}
	if exp.Artifacts, err = queryMaps(ctx, tx,
		`SELECT artifact_id, repository_id, name, version, type, size, checksum, uploaded_at
		 FROM artifacts WHERE tenant_id = $1 ORDER BY uploaded_at LIMIT $2`, tenantID, maxExportArtifacts+1); err != nil {
		return nil, err
	}
	if len(exp.Artifacts) > maxExportArtifacts {
		exp.Artifacts = exp.Artifacts[:maxExportArtifacts]
		exp.ArtifactsTruncate = true
	}
	exp.SettingsHistory, _ = policies.History(ctx, tenantID, 200, 0)
	return exp, nil
}

// DB exposes the connection for platform-level maintenance endpoints.
func (s *TenantManagementService) DB() *sql.DB { return s.db }
