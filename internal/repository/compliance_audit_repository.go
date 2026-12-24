package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// The compliance audit trail is the part of the tenant's audit log that
// records compliance decisions: legal holds, erasure requests, retention
// policies and runs, policy changes, evidence exports and CRA reports.
// Events live in audit_logs, which is append-only and hash-chained per
// tenant, so the trail is as tamper-evident as the rest of the audit log.
//
// Compliance events use event_type "compliance.<area>" and an action named
// "<area>.<verb>". Two older writers are included under their own names:
// evidence exports (event_type "compliance") and CRA reports ("cra_report").

// ComplianceAreas are the areas the trail can be filtered by.
var ComplianceAreas = []string{"legal_hold", "erasure", "retention", "policy", "export", "cra"}

// complianceAreaExpr maps an audit_logs row to its compliance area.
const complianceAreaExpr = `CASE
	WHEN al.event_type LIKE 'compliance.%' THEN substr(al.event_type, 12)
	WHEN al.event_type = 'compliance' THEN 'export'
	WHEN al.event_type = 'cra_report' THEN 'cra'
END`

const complianceEventFilter = `(al.event_type LIKE 'compliance.%' OR al.event_type IN ('compliance', 'cra_report'))`

// ComplianceAuditEvent is one entry of the trail.
type ComplianceAuditEvent struct {
	ID           uuid.UUID       `json:"id"`
	Seq          *int64          `json:"seq,omitempty"`
	At           time.Time       `json:"at"`
	Area         string          `json:"area"`
	Action       string          `json:"action"`
	Summary      string          `json:"summary"`
	ResourceType string          `json:"resource_type"`
	ResourceID   string          `json:"resource_id"`
	ActorID      *uuid.UUID      `json:"actor_id,omitempty"`
	Actor        string          `json:"actor"`
	IPAddress    string          `json:"ip_address,omitempty"`
	Success      bool            `json:"success"`
	Error        string          `json:"error,omitempty"`
	Details      json.RawMessage `json:"details,omitempty"`
}

// ComplianceAuditFilter narrows the trail. Zero values mean no filter.
type ComplianceAuditFilter struct {
	Area       string
	Action     string
	ActorID    *uuid.UUID
	ResourceID string
	Outcome    string // "success" or "failure"
	From, To   time.Time
	Search     string
	Limit      int
	Offset     int
}

func (f ComplianceAuditFilter) where(tenantID uuid.UUID) (string, []interface{}) {
	conds := []string{"al.tenant_id = $1", complianceEventFilter}
	args := []interface{}{tenantID}
	add := func(cond string, v interface{}) {
		args = append(args, v)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.Area != "" {
		// The expression holds '%' (LIKE): keep it out of the format string.
		args = append(args, f.Area)
		conds = append(conds, "("+complianceAreaExpr+") = "+fmt.Sprintf("$%d", len(args)))
	}
	if f.Action != "" {
		add("al.action = $%d", f.Action)
	}
	if f.ActorID != nil {
		add("al.user_id = $%d", *f.ActorID)
	}
	if f.ResourceID != "" {
		add("al.resource_id = $%d", f.ResourceID)
	}
	switch f.Outcome {
	case "success":
		conds = append(conds, "al.success")
	case "failure":
		conds = append(conds, "NOT al.success")
	}
	if !f.From.IsZero() {
		add("al.timestamp >= $%d", f.From)
	}
	if !f.To.IsZero() {
		add("al.timestamp < $%d", f.To)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		pattern := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
		add(`(al.action ILIKE $%[1]d OR al.resource_id ILIKE $%[1]d OR al.metadata->>'summary' ILIKE $%[1]d
			OR COALESCE(u.username, al.metadata->>'actor', '') ILIKE $%[1]d)`, pattern)
	}
	return strings.Join(conds, " AND "), args
}

// ComplianceAuditRepository reads the compliance audit trail.
type ComplianceAuditRepository struct{ db *sql.DB }

func NewComplianceAuditRepository(db *sql.DB) *ComplianceAuditRepository {
	return &ComplianceAuditRepository{db: db}
}

const complianceAuditSelect = `
	SELECT al.log_id, al.chain_seq, al.timestamp, ` + complianceAreaExpr + `, al.action,
	       COALESCE(al.metadata->>'summary', ''), al.resource_type, al.resource_id,
	       al.user_id, COALESCE(u.username, (` + database.VisibleAuditMetadata + `)->>'actor', (` + database.VisibleAuditMetadata + `)->>'username', ''),
	       COALESCE(host(al.ip_address), ''), COALESCE(al.success, true), COALESCE(al.error_msg, ''),
	       al.metadata->'details'
	FROM audit_logs al
	LEFT JOIN users u ON u.user_id = al.user_id`

func scanComplianceEvent(rows *sql.Rows) (ComplianceAuditEvent, error) {
	var e ComplianceAuditEvent
	var seq sql.NullInt64
	var actor uuid.NullUUID
	var details []byte
	err := rows.Scan(&e.ID, &seq, &e.At, &e.Area, &e.Action, &e.Summary, &e.ResourceType, &e.ResourceID,
		&actor, &e.Actor, &e.IPAddress, &e.Success, &e.Error, &details)
	if seq.Valid {
		e.Seq = &seq.Int64
	}
	if actor.Valid {
		e.ActorID = &actor.UUID
	}
	if len(details) > 0 && string(details) != "null" {
		e.Details = details
	}
	return e, err
}

// List returns one page of the trail, newest first, and how many events
// match in all.
func (r *ComplianceAuditRepository) List(ctx context.Context, tenantID uuid.UUID, f ComplianceAuditFilter) ([]ComplianceAuditEvent, int64, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where, args := f.where(tenantID)
	var total int64
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM audit_logs al LEFT JOIN users u ON u.user_id = al.user_id WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := r.db.QueryContext(ctx, complianceAuditSelect+` WHERE `+where+
		fmt.Sprintf(` ORDER BY al.timestamp DESC, al.chain_seq DESC NULLS LAST LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	events := []ComplianceAuditEvent{}
	for rows.Next() {
		e, err := scanComplianceEvent(rows)
		if err != nil {
			return nil, 0, err
		}
		events = append(events, e)
	}
	return events, total, rows.Err()
}

// Each calls fn for every event matching f, oldest first, up to max events.
// It is for exports: the caller streams events out as they come.
func (r *ComplianceAuditRepository) Each(ctx context.Context, tenantID uuid.UUID, f ComplianceAuditFilter, max int, fn func(ComplianceAuditEvent) error) error {
	where, args := f.where(tenantID)
	args = append(args, max)
	rows, err := r.db.QueryContext(ctx, complianceAuditSelect+` WHERE `+where+
		fmt.Sprintf(` ORDER BY al.timestamp, al.chain_seq NULLS FIRST LIMIT $%d`, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		e, err := scanComplianceEvent(rows)
		if err != nil {
			return err
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ComplianceAuditSummary counts the trail's events by area and outcome in
// a period, and lists the actions and actors seen, for the page's filters.
type ComplianceAuditSummary struct {
	Total    int64            `json:"total"`
	Failures int64            `json:"failures"`
	ByArea   map[string]int64 `json:"by_area"`
	Actions  []string         `json:"actions"`
	Actors   []AuditActor     `json:"actors"`
}

// AuditActor is someone who appears in the trail.
type AuditActor struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// Summary describes the events since a time.
func (r *ComplianceAuditRepository) Summary(ctx context.Context, tenantID uuid.UUID, since time.Time) (*ComplianceAuditSummary, error) {
	s := &ComplianceAuditSummary{ByArea: map[string]int64{}, Actions: []string{}, Actors: []AuditActor{}}
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+complianceAreaExpr+`, count(*), count(*) FILTER (WHERE NOT COALESCE(al.success, true))
		FROM audit_logs al
		WHERE al.tenant_id = $1 AND `+complianceEventFilter+` AND al.timestamp >= $2
		GROUP BY 1`, tenantID, since)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var area string
		var n, failed int64
		if err := rows.Scan(&area, &n, &failed); err != nil {
			rows.Close()
			return nil, err
		}
		s.ByArea[area] = n
		s.Total += n
		s.Failures += failed
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = r.db.QueryContext(ctx, `
		SELECT DISTINCT al.action FROM audit_logs al
		WHERE al.tenant_id = $1 AND `+complianceEventFilter+` ORDER BY 1 LIMIT 200`, tenantID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			rows.Close()
			return nil, err
		}
		s.Actions = append(s.Actions, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = r.db.QueryContext(ctx, `
		SELECT DISTINCT u.user_id, u.username FROM audit_logs al JOIN users u ON u.user_id = al.user_id
		WHERE al.tenant_id = $1 AND `+complianceEventFilter+` ORDER BY u.username LIMIT 200`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a AuditActor
		if err := rows.Scan(&a.ID, &a.Name); err != nil {
			return nil, err
		}
		s.Actors = append(s.Actors, a)
	}
	return s, rows.Err()
}
