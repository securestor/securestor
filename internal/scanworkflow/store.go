package scanworkflow

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

var (
	ErrNotFound        = errors.New("workflow not found")
	ErrVersionConflict = errors.New("workflow was changed by someone else")
	ErrDuplicateName   = errors.New("a workflow with this name already exists")
)

// Store keeps tenants' workflows in Postgres. Every query runs in a
// transaction scoped to the tenant (row-level security) and also filters on
// tenant_id.
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Version is one saved version of a workflow.
type Version struct {
	Version    int        `json:"version"`
	Definition Definition `json:"definition"`
	ChangeNote string     `json:"change_note"`
	ChangedBy  *uuid.UUID `json:"changed_by,omitempty"`
	ChangedAt  time.Time  `json:"changed_at"`
}

const workflowColumns = `workflow_id, tenant_id, name, description, enabled, priority, scope, steps, execution,
	triggers, gates, version, created_by, updated_by, created_at, updated_at`

func scanWorkflow(row interface{ Scan(...any) error }) (Workflow, error) {
	var (
		w                       Workflow
		id                      uuid.UUID
		scope, steps, execution []byte
		triggers, gates         []byte
		createdBy, updatedBy    uuid.NullUUID
	)
	if err := row.Scan(&id, &w.TenantID, &w.Name, &w.Description, &w.Enabled, &w.Priority, &scope, &steps, &execution,
		&triggers, &gates, &w.Version, &createdBy, &updatedBy, &w.CreatedAt, &w.UpdatedAt); err != nil {
		return w, err
	}
	w.ID = id.String()
	if createdBy.Valid {
		w.CreatedBy = &createdBy.UUID
	}
	if updatedBy.Valid {
		w.UpdatedBy = &updatedBy.UUID
	}
	if err := json.Unmarshal(scope, &w.Scope); err != nil {
		return w, fmt.Errorf("decode workflow scope: %w", err)
	}
	if err := json.Unmarshal(steps, &w.Steps); err != nil {
		return w, fmt.Errorf("decode workflow steps: %w", err)
	}
	if err := json.Unmarshal(execution, &w.Execution); err != nil {
		return w, fmt.Errorf("decode workflow execution: %w", err)
	}
	if err := json.Unmarshal(triggers, &w.Triggers); err != nil {
		return w, fmt.Errorf("decode workflow triggers: %w", err)
	}
	if err := json.Unmarshal(gates, &w.Gates); err != nil {
		return w, fmt.Errorf("decode workflow gates: %w", err)
	}
	return w, nil
}

func (s *Store) list(ctx context.Context, tenantID uuid.UUID, enabledOnly bool) ([]Workflow, error) {
	out := []Workflow{}
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+workflowColumns+` FROM scan_workflows
			WHERE tenant_id = $1 AND ($2 = false OR enabled)
			ORDER BY priority, name`, tenantID, enabledOnly)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWorkflow(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list workflows: %w", err)
	}
	return out, nil
}

// List returns all of the tenant's workflows.
func (s *Store) List(ctx context.Context, tenantID uuid.UUID) ([]Workflow, error) {
	return s.list(ctx, tenantID, false)
}

// ListEnabled returns the tenant's enabled workflows, for matching scans.
func (s *Store) ListEnabled(ctx context.Context, tenantID uuid.UUID) ([]Workflow, error) {
	return s.list(ctx, tenantID, true)
}

// Get returns one workflow.
func (s *Store) Get(ctx context.Context, tenantID, id uuid.UUID) (Workflow, error) {
	var w Workflow
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var err error
		w, err = scanWorkflow(tx.QueryRowContext(ctx, `SELECT `+workflowColumns+` FROM scan_workflows
			WHERE tenant_id = $1 AND workflow_id = $2`, tenantID, id))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	if err != nil {
		return w, fmt.Errorf("get workflow: %w", err)
	}
	return w, nil
}

// encoded is a definition's JSON columns and its next scheduled run.
type encoded struct {
	scope, steps, execution, triggers, gates []byte
	nextRun                                  sql.NullTime
}

func encodeDefinition(d Definition) (e encoded, err error) {
	for _, f := range []struct {
		dst *[]byte
		v   any
	}{{&e.scope, d.Scope}, {&e.steps, d.Steps}, {&e.execution, d.Execution}, {&e.triggers, d.Triggers}, {&e.gates, d.Gates}} {
		if *f.dst, err = json.Marshal(f.v); err != nil {
			return e, err
		}
	}
	if next := d.Triggers.NextRun(time.Now()); d.Enabled && !next.IsZero() {
		e.nextRun = sql.NullTime{Time: next, Valid: true}
	}
	return e, nil
}

func recordVersion(ctx context.Context, tx *sql.Tx, w Workflow, note string, by uuid.UUID) error {
	def, err := json.Marshal(w.Definition)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO scan_workflow_versions (workflow_id, version, tenant_id, definition, change_note, changed_by)
		VALUES ($1, $2, $3, $4, $5, $6)`, w.ID, w.Version, w.TenantID, def, note, nullID(by))
	return err
}

func nullID(id uuid.UUID) uuid.NullUUID { return uuid.NullUUID{UUID: id, Valid: id != uuid.Nil} }

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

// Create stores a new workflow at version 1.
func (s *Store) Create(ctx context.Context, tenantID, by uuid.UUID, d Definition, note string) (Workflow, error) {
	var w Workflow
	e, err := encodeDefinition(d)
	if err != nil {
		return w, err
	}
	err = database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var err error
		w, err = scanWorkflow(tx.QueryRowContext(ctx, `INSERT INTO scan_workflows
			(tenant_id, name, description, enabled, priority, scope, steps, execution, triggers, gates,
			 next_scheduled_at, created_by, updated_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
			RETURNING `+workflowColumns,
			tenantID, d.Name, d.Description, d.Enabled, d.Priority, e.scope, e.steps, e.execution, e.triggers, e.gates,
			e.nextRun, nullID(by)))
		if err != nil {
			return err
		}
		return recordVersion(ctx, tx, w, note, by)
	})
	if isUniqueViolation(err) {
		return w, ErrDuplicateName
	}
	if err != nil {
		return w, fmt.Errorf("create workflow: %w", err)
	}
	return w, nil
}

// Update replaces a workflow's definition. expectedVersion must be the version
// the caller edited; otherwise ErrVersionConflict, so concurrent edits never
// silently overwrite each other.
func (s *Store) Update(ctx context.Context, tenantID, id uuid.UUID, expectedVersion int, by uuid.UUID, d Definition, note string) (Workflow, error) {
	var w Workflow
	e, err := encodeDefinition(d)
	if err != nil {
		return w, err
	}
	err = database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		var err error
		w, err = scanWorkflow(tx.QueryRowContext(ctx, `UPDATE scan_workflows SET
				name = $4, description = $5, enabled = $6, priority = $7, scope = $8, steps = $9, execution = $10,
				triggers = $11, gates = $12, next_scheduled_at = $13,
				version = version + 1, updated_by = $14, updated_at = NOW()
			WHERE tenant_id = $1 AND workflow_id = $2 AND version = $3
			RETURNING `+workflowColumns,
			tenantID, id, expectedVersion, d.Name, d.Description, d.Enabled, d.Priority, e.scope, e.steps, e.execution,
			e.triggers, e.gates, e.nextRun, nullID(by)))
		if errors.Is(err, sql.ErrNoRows) {
			var exists bool
			if qerr := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM scan_workflows WHERE tenant_id = $1 AND workflow_id = $2)`,
				tenantID, id).Scan(&exists); qerr != nil {
				return qerr
			}
			if exists {
				return ErrVersionConflict
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return recordVersion(ctx, tx, w, note, by)
	})
	switch {
	case errors.Is(err, ErrVersionConflict), errors.Is(err, ErrNotFound):
		return w, err
	case isUniqueViolation(err):
		return w, ErrDuplicateName
	case err != nil:
		return w, fmt.Errorf("update workflow: %w", err)
	}
	return w, nil
}

// SetEnabled turns a workflow on or off as a new version.
func (s *Store) SetEnabled(ctx context.Context, tenantID, id uuid.UUID, enabled bool, by uuid.UUID) (Workflow, error) {
	w, err := s.Get(ctx, tenantID, id)
	if err != nil {
		return w, err
	}
	if w.Enabled == enabled {
		return w, nil
	}
	d := w.Definition
	d.Enabled = enabled
	note := "disabled"
	if enabled {
		note = "enabled"
	}
	return s.Update(ctx, tenantID, id, w.Version, by, d, note)
}

// Delete removes a workflow and its versions. Scans that ran it keep its id,
// name and version in their metadata.
func (s *Store) Delete(ctx context.Context, tenantID, id uuid.UUID) error {
	var n int64
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM scan_workflows WHERE tenant_id = $1 AND workflow_id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return fmt.Errorf("delete workflow: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Versions lists a workflow's saved versions, newest first.
func (s *Store) Versions(ctx context.Context, tenantID, id uuid.UUID, limit int) ([]Version, error) {
	out := []Version{}
	err := database.WithTenant(ctx, s.db, tenantID, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT version, definition, change_note, changed_by, changed_at
			FROM scan_workflow_versions WHERE tenant_id = $1 AND workflow_id = $2
			ORDER BY version DESC LIMIT $3`, tenantID, id, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				v   Version
				def []byte
				by  uuid.NullUUID
			)
			if err := rows.Scan(&v.Version, &def, &v.ChangeNote, &by, &v.ChangedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(def, &v.Definition); err != nil {
				return err
			}
			if by.Valid {
				v.ChangedBy = &by.UUID
			}
			out = append(out, v)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list workflow versions: %w", err)
	}
	return out, nil
}
