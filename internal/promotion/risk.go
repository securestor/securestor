package promotion

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

// A build that passed its gate in March can meet a new vulnerability in June. The
// policy check of every stage's current build runs again when one of its artifacts
// was scanned, and every recheckEvery (the exploited-vulnerability list, waivers and
// policies change too). A build that no longer passes is at risk. It stays where it
// is, because taking it out would break what runs on it; people are told.

const (
	recheckEvery   = time.Hour
	recheckBatch   = 200 // builds per round
	recheckWorkers = 3
)

// AtRisk is a build that stopped meeting the policy of a stage it is current in.
type AtRisk struct {
	Build     BuildRef
	Lifecycle string
	Stage     string
	Problems  []Check
	stage     Stage
}

// checksJSON reads a JSON list of checks from a column; NULL leaves the list alone.
type checksJSON struct{ dst *[]Check }

func (c checksJSON) Scan(v any) error {
	if v == nil {
		return nil
	}
	raw, ok := v.([]byte)
	if !ok {
		return fmt.Errorf("checks: unexpected %T", v)
	}
	return json.Unmarshal(raw, c.dst)
}

// RunRechecks looks for builds at risk, every interval until ctx ends.
func (e *Engine) RunRechecks(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := e.Recheck(ctx); err != nil && ctx.Err() == nil {
			slog.Error("check of released builds failed", "component", "promotion", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type dueCheck struct {
	tenant, lifecycle, stage, build uuid.UUID
	lastScan                        pq.NullTime
}

// Recheck runs the policy checks that are due, and tells OnAtRisk about the builds
// that became at risk, once for each tenant.
func (e *Engine) Recheck(ctx context.Context) error {
	rows, err := e.Store.DB.QueryContext(database.WithSystemScope(ctx), `
		SELECT c.tenant_id, st.lifecycle_id, c.stage_id, c.build_id, scans.newest
		FROM stage_current_builds c JOIN lifecycle_stages st ON st.stage_id = c.stage_id
		LEFT JOIN stage_build_checks k ON k.build_id = c.build_id AND k.stage_id = c.stage_id
		CROSS JOIN LATERAL (
			SELECT MAX(COALESCE(s.completed_at, s.created_at)) AS newest FROM build_artifacts ba
			JOIN security_scans s ON s.tenant_id = c.tenant_id AND s.artifact_id = ba.artifact_id AND s.status IN ('completed', 'failed')
			WHERE ba.build_id = c.build_id) scans
		-- the first check follows the promotion at once: later scans are compared with it
		WHERE k.checked_at IS NULL OR k.checked_at < $1 OR scans.newest IS DISTINCT FROM k.last_scan
		ORDER BY row_number() OVER (PARTITION BY c.tenant_id ORDER BY k.checked_at NULLS FIRST), k.checked_at NULLS FIRST
		LIMIT $2`, e.now().Add(-recheckEvery), recheckBatch)
	if err != nil {
		return err
	}
	var due []dueCheck
	for rows.Next() {
		var d dueCheck
		if err := rows.Scan(&d.tenant, &d.lifecycle, &d.stage, &d.build, &d.lastScan); err != nil {
			rows.Close()
			return err
		}
		due = append(due, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	work := make(chan dueCheck)
	found := map[uuid.UUID][]AtRisk{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < min(recheckWorkers, len(due)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range work {
				risk, err := e.recheckOne(database.WithTenantScope(ctx, d.tenant), d)
				if err != nil {
					if ctx.Err() == nil {
						slog.Warn("released build not checked again", "component", "promotion", "build_id", d.build, "stage_id", d.stage, "error", err)
					}
					continue
				}
				if risk != nil {
					mu.Lock()
					found[d.tenant] = append(found[d.tenant], *risk)
					mu.Unlock()
				}
			}
		}()
	}
	for _, d := range due {
		if ctx.Err() != nil {
			break
		}
		work <- d
	}
	close(work)
	wg.Wait()
	if e.OnAtRisk != nil {
		for tenant, list := range found {
			e.OnAtRisk(database.WithTenantScope(ctx, tenant), tenant, list)
		}
	}
	return ctx.Err()
}

// recheckOne checks one build again and stores the outcome. It returns the build
// when it has just become at risk.
func (e *Engine) recheckOne(ctx context.Context, d dueCheck) (*AtRisk, error) {
	db := e.Store.DB
	b, err := loadBuild(ctx, db, d.tenant, d.build, false)
	if err != nil {
		return nil, err
	}
	l, err := e.Store.get(ctx, db, d.tenant, d.lifecycle.String())
	if err != nil {
		return nil, err
	}
	out := &AtRisk{Build: b.BuildRef, Lifecycle: l.Name}
	for _, st := range l.Stages {
		if st.ID == d.stage {
			out.Stage, out.stage = st.Name, st
		}
	}
	if out.Stage == "" {
		return nil, fmt.Errorf("%w: stage not found", ErrNotFound)
	}
	accepted, err := e.acceptedProblems(ctx, d)
	if err != nil {
		return nil, err
	}
	waiting := false
	artifacts, checkErr := e.artifactChecks(ctx, db, d.tenant, d.build, &out.stage, func(name, status, detail string) {
		switch {
		case status == CheckPending:
			waiting = true
		case status == CheckFail && !accepted[Check{Name: name, Status: CheckOverridden, Detail: detail}]:
			out.Problems = append(out.Problems, Check{Name: name, Status: status, Detail: detail})
		}
	})
	if checkErr == nil {
		var more []GateCheck
		more, checkErr = e.gateChecks(ctx, GateInput{TenantID: d.tenant, Project: b.Name, Lifecycle: l.Name, Stage: out.Stage, Artifacts: artifacts, Released: true})
		for _, c := range more {
			switch {
			case c.Status == CheckPending, c.Undecided:
				waiting = true
			case c.Status == CheckFail && !accepted[Check{Name: c.Name, Status: CheckOverridden, Detail: c.Detail}]:
				out.Problems = append(out.Problems, c.Check)
			}
		}
	}
	if checkErr != nil || (waiting && len(out.Problems) == 0) {
		// A scan is running, or the check did not work: keep what was known. A
		// finished scan brings the build back here at once.
		_, err := db.ExecContext(ctx, `
			INSERT INTO stage_build_checks (build_id, stage_id, tenant_id, checked_at, last_scan) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (build_id, stage_id) DO UPDATE SET checked_at = EXCLUDED.checked_at, last_scan = EXCLUDED.last_scan`,
			d.build, d.stage, d.tenant, e.now(), d.lastScan)
		if checkErr != nil {
			return nil, checkErr
		}
		return nil, err
	}
	raw, err := json.Marshal(append([]Check{}, out.Problems...))
	if err != nil {
		return nil, err
	}
	var before, since pq.NullTime
	err = db.QueryRowContext(ctx, `
		WITH old AS (SELECT at_risk_since FROM stage_build_checks WHERE build_id = $1 AND stage_id = $2)
		INSERT INTO stage_build_checks AS k (build_id, stage_id, tenant_id, problems, at_risk_since, checked_at, last_scan)
		VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN $6::timestamptz END, $6, $7)
		ON CONFLICT (build_id, stage_id) DO UPDATE SET problems = EXCLUDED.problems, checked_at = EXCLUDED.checked_at,
			last_scan = EXCLUDED.last_scan, at_risk_since = CASE WHEN $5 THEN COALESCE(k.at_risk_since, EXCLUDED.at_risk_since) END
		RETURNING (SELECT at_risk_since FROM old), k.at_risk_since`,
		d.build, d.stage, d.tenant, raw, len(out.Problems) > 0, e.now(), d.lastScan).Scan(&before, &since)
	if err != nil {
		return nil, err
	}
	if since.Valid && !before.Valid {
		return out, nil
	}
	return nil, nil
}

// acceptedProblems are the failed checks an administrator overrode when the build
// entered the stage. The same check with another finding is a new problem.
func (e *Engine) acceptedProblems(ctx context.Context, d dueCheck) (map[Check]bool, error) {
	rows, err := e.Store.DB.QueryContext(ctx, `SELECT checks FROM promotions
		WHERE tenant_id = $1 AND build_id = $2 AND stage_id = $3 AND status = 'promoted' AND kind = 'override'`, d.tenant, d.build, d.stage)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[Check]bool{}
	for rows.Next() {
		var checks []Check
		if err := rows.Scan(checksJSON{&checks}); err != nil {
			return nil, err
		}
		for _, c := range checks {
			if c.Status == CheckOverridden {
				c.Source = "" // the finding was accepted, whichever version of the policy found it
				out[c] = true
			}
		}
	}
	return out, rows.Err()
}

// Owners returns who answers for a project in a stage: the members and approvers of
// its team or, without a team, the stage's approver group. nil: the release managers.
func (e *Engine) Owners(ctx context.Context, tenantID uuid.UUID, r AtRisk) ([]uuid.UUID, error) {
	var approvers uuid.NullUUID
	if r.stage.ApproverGroup != nil {
		approvers = uuid.NullUUID{UUID: r.stage.ApproverGroup.ID, Valid: true}
	}
	rows, err := e.Store.DB.QueryContext(ctx, `
		WITH team AS (SELECT t.member_group_id, t.approver_group_id FROM team_projects tp JOIN project_teams t ON t.team_id = tp.team_id
				WHERE tp.tenant_id = $1 AND tp.build_name = $2 AND COALESCE(t.member_group_id, t.approver_group_id) IS NOT NULL),
			groups AS (SELECT member_group_id AS id FROM team UNION SELECT approver_group_id FROM team
				UNION SELECT $3::uuid WHERE NOT EXISTS (SELECT 1 FROM team))
		SELECT DISTINCT m.user_id FROM user_group_members m JOIN users u ON u.user_id = m.user_id
		WHERE m.group_id IN (SELECT id FROM groups WHERE id IS NOT NULL) AND u.is_active LIMIT 200`, tenantID, r.Build.Name, approvers)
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
