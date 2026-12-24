package posture

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/findings"
)

// Store reads the facts behind the controls and keeps the daily snapshots.
// Every query filters by tenant_id explicitly; row-level security, applied
// from the request context, is the backstop.
type Store struct {
	db       *sql.DB
	findings *findings.Store
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db, findings: findings.NewStore(db)}
}

// Gather reads every fact group. A failing group is recorded in Facts.Errors
// and the others still run, so one broken table does not blank the page.
func (s *Store) Gather(ctx context.Context, tenantID uuid.UUID) Facts {
	f := Facts{Errors: map[string]error{}}
	run := func(group string, fn func() error) {
		if err := fn(); err != nil {
			f.Errors[group] = err
		}
	}

	run(GroupFindings, func() error {
		all, err := s.findings.Findings(ctx, tenantID)
		if err != nil {
			return err
		}
		f.Findings = findings.Select(all, findings.Query{Limit: 1}).Summary
		return nil
	})

	run(GroupExposures, func() error {
		return s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM exploited_exposures
			WHERE tenant_id = $1 AND status = 'new' AND resolved_at IS NULL`, tenantID).Scan(&f.ExploitedOpen)
	})

	run(GroupCoverage, func() error {
		// In scope: artifacts in released product releases, or every artifact
		// until a release lists any. Scan coverage follows the download gate:
		// only an artifact whose latest finished scan completed counts.
		var released bool
		err := s.db.QueryRowContext(ctx, `
			WITH released AS (
				SELECT DISTINCT pra.artifact_id
				FROM product_release_artifacts pra
				JOIN product_releases pr ON pr.release_id = pra.release_id
				WHERE pra.tenant_id = $1 AND pr.status = 'released'
			), in_scope AS (
				SELECT artifact_id FROM released
				UNION ALL
				SELECT a.artifact_id FROM artifacts a
				WHERE a.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM released)
			)
			SELECT EXISTS (SELECT 1 FROM released),
			       COUNT(*),
			       COUNT(*) FILTER (WHERE ls.status = 'completed'),
			       COUNT(*) FILTER (WHERE EXISTS (
			           SELECT 1 FROM artifact_sboms sb WHERE sb.tenant_id = $1 AND sb.artifact_id = s.artifact_id)),
			       COUNT(*) FILTER (WHERE EXISTS (
			           SELECT 1 FROM artifact_attestations at
			           WHERE at.tenant_id = $1 AND at.artifact_id = s.artifact_id AND at.verification_status = 'verified'))
			FROM in_scope s
			LEFT JOIN LATERAL (
				SELECT ss.status FROM security_scans ss
				WHERE ss.tenant_id = $1 AND ss.artifact_id = s.artifact_id AND ss.status IN ('completed', 'failed')
				ORDER BY COALESCE(ss.completed_at, ss.created_at) DESC
				LIMIT 1
			) ls ON true`, tenantID).Scan(&released, &f.InScope, &f.Scanned, &f.WithSBOM, &f.WithProvenance)
		f.Scope = ScopeAll
		if released {
			f.Scope = ScopeReleased
		}
		return err
	})

	run(GroupProducts, func() error {
		return s.db.QueryRowContext(ctx, `
			SELECT (SELECT COUNT(*) FROM products WHERE tenant_id = $1),
			       (SELECT COUNT(*) FROM products WHERE tenant_id = $1 AND COALESCE(btrim(security_contact), '') = ''),
			       COUNT(*) FILTER (WHERE support_until >= CURRENT_DATE AND support_until < CURRENT_DATE + $2::int),
			       COUNT(*) FILTER (WHERE support_until < CURRENT_DATE)
			FROM product_releases
			WHERE tenant_id = $1 AND status = 'released'`,
			tenantID, int(SupportEndingWithin.Hours()/24)).
			Scan(&f.Products, &f.ProductsNoContact, &f.ReleasesSupportEnding, &f.ReleasesSupportEnded)
	})

	run(GroupPolicies, func() error {
		return s.db.QueryRowContext(ctx, `
			SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'active')
			FROM compliance_policies WHERE tenant_id = $1`, tenantID).Scan(&f.PoliciesTotal, &f.PoliciesActive)
	})

	run(GroupRetention, func() error {
		// Past the grace period and still not deleted (a legal hold may be why).
		return s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM retention_records
			WHERE tenant_id = $1 AND deleted_at IS NULL
			  AND status NOT IN ('deleted', 'cancelled')
			  AND grace_period_expires_at < NOW()`, tenantID).Scan(&f.RetentionOverdue)
	})

	run(GroupLegalHolds, func() error {
		return s.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FILTER (WHERE status = 'active'),
			       COUNT(*) FILTER (WHERE status = 'pending' AND created_at < NOW() - make_interval(secs => $2)),
			       COUNT(*) FILTER (WHERE status = 'active' AND end_date IS NOT NULL AND end_date < NOW())
			FROM legal_holds WHERE tenant_id = $1`,
			tenantID, LegalHoldPendingStale.Seconds()).
			Scan(&f.HoldsActive, &f.HoldsPendingStale, &f.HoldsPastEndDate)
	})

	run(GroupErasure, func() error {
		return s.db.QueryRowContext(ctx, `
			WITH open AS (
				SELECT created_at FROM data_erasure_requests
				WHERE tenant_id = $1 AND status NOT IN ('completed', 'cancelled', 'rejected')
			)
			SELECT COUNT(*),
			       COUNT(*) FILTER (WHERE created_at < NOW() - make_interval(secs => $2)),
			       COUNT(*) FILTER (WHERE created_at >= NOW() - make_interval(secs => $2)
			                          AND created_at < NOW() - make_interval(secs => $3))
			FROM open`,
			tenantID, ErasureDeadline.Seconds(), (ErasureDeadline-ErasureDueSoon).Seconds()).
			Scan(&f.ErasureOpen, &f.ErasureOverdue, &f.ErasureDueSoon)
	})

	run(GroupAudit, func() error {
		var at sql.NullTime
		err := s.db.QueryRowContext(ctx, `
			SELECT COALESCE(h.seq, 0), COALESCE(c.seq, 0), c.created_at
			FROM (SELECT 1) one
			LEFT JOIN audit_chain_heads h ON h.tenant_id = $1
			LEFT JOIN LATERAL (
				SELECT seq, created_at FROM audit_chain_checkpoints
				WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1
			) c ON true`, tenantID).Scan(&f.AuditHeadSeq, &f.AuditCheckpointSeq, &at)
		if at.Valid {
			t := at.Time
			f.AuditCheckpointAt = &t
		}
		return err
	})

	return f
}

// DayPoint is one day of history.
type DayPoint struct {
	Day     string `json:"day"` // YYYY-MM-DD
	Passing int    `json:"passing"`
	Warning int    `json:"warning"`
	Failing int    `json:"failing"`
	Unknown int    `json:"unknown"`
}

// SaveSnapshot records the day's result; a later save the same day replaces it.
func (s *Store) SaveSnapshot(ctx context.Context, tenantID uuid.UUID, at time.Time, sum Summary, controls []Control) error {
	statuses := make(map[string]Status, len(controls))
	for _, c := range controls {
		statuses[c.ID] = c.Status
	}
	doc, err := json.Marshal(statuses)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO compliance_posture_snapshots (tenant_id, day, passing, warning, failing, unknown, controls, computed_at)
		VALUES ($1, $2::date, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, day) DO UPDATE SET
			passing = EXCLUDED.passing, warning = EXCLUDED.warning, failing = EXCLUDED.failing,
			unknown = EXCLUDED.unknown, controls = EXCLUDED.controls, computed_at = EXCLUDED.computed_at`,
		tenantID, at.UTC().Format("2006-01-02"), sum.Passing, sum.Warning, sum.Failing, sum.Unknown, doc, at)
	if err != nil {
		return fmt.Errorf("save posture snapshot: %w", err)
	}
	return nil
}

// History returns up to days of snapshots, oldest first.
func (s *Store) History(ctx context.Context, tenantID uuid.UUID, days int) ([]DayPoint, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT to_char(day, 'YYYY-MM-DD'), passing, warning, failing, unknown
		FROM compliance_posture_snapshots
		WHERE tenant_id = $1 AND day > CURRENT_DATE - $2::int
		ORDER BY day`, tenantID, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DayPoint{}
	for rows.Next() {
		var p DayPoint
		if err := rows.Scan(&p.Day, &p.Passing, &p.Warning, &p.Failing, &p.Unknown); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ActiveTenants lists the tenants the daily snapshot covers. The caller's
// context must have system scope.
func (s *Store) ActiveTenants(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT tenant_id FROM tenants WHERE COALESCE(status, 'active') = 'active' ORDER BY tenant_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
