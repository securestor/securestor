package promotion

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const promotionColumns = `
	p.promotion_id, b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status, b.ci_verified, b.started_at,
	p.lifecycle_id, l.name, p.stage_id, st.name, st.approvals, p.kind, p.status, p.waiting_for, p.checks, p.reason,
	p.requested_by, COALESCE(u.username, ''), p.created_at, p.decided_at, COALESCE(t.name, ''), f.promotion_id IS NOT NULL`

const promotionFrom = ` FROM promotions p
	JOIN builds b ON b.build_id = p.build_id
	JOIN lifecycles l ON l.lifecycle_id = p.lifecycle_id
	JOIN lifecycle_stages st ON st.stage_id = p.stage_id
	LEFT JOIN promotion_proofs f ON f.promotion_id = p.promotion_id
	LEFT JOIN users u ON u.user_id = p.requested_by
	LEFT JOIN team_projects tp ON tp.tenant_id = b.tenant_id AND tp.build_name = b.name
	LEFT JOIN project_teams t ON t.team_id = tp.team_id`

func scanPromotion(row interface{ Scan(...any) error }) (Promotion, error) {
	var p Promotion
	var checks []byte
	var requester uuid.NullUUID
	var requesterName string
	var decided sql.NullTime
	err := row.Scan(&p.ID, &p.Build.ID, &p.Build.Name, &p.Build.Number, &p.Build.Version, &p.Build.Status,
		&p.Build.CIVerified, &p.Build.StartedAt, &p.LifecycleID, &p.Lifecycle, &p.StageID, &p.Stage, &p.ApprovalsNeeded,
		&p.Kind, &p.Status, pq.Array(&p.WaitingFor), &checks, &p.Reason, &requester, &requesterName, &p.CreatedAt, &decided, &p.Team, &p.HasProof)
	if err != nil {
		return p, err
	}
	p.Checks = []Check{}
	if len(checks) > 0 {
		if err := json.Unmarshal(checks, &p.Checks); err != nil {
			return p, err
		}
	}
	if requester.Valid {
		p.RequestedBy = &Ref{ID: requester.UUID, Name: requesterName}
	}
	if decided.Valid {
		p.DecidedAt = &decided.Time
	}
	return p, nil
}

func loadApprovals(ctx context.Context, q querier, ids []uuid.UUID) (map[uuid.UUID][]Approval, error) {
	out := map[uuid.UUID][]Approval{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, `
		SELECT a.promotion_id, a.approver_id, COALESCE(u.username, ''), a.decision, a.comment, a.created_at
		FROM promotion_approvals a LEFT JOIN users u ON u.user_id = a.approver_id
		WHERE a.promotion_id = ANY($1) ORDER BY a.created_at`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid uuid.UUID
		var a Approval
		if err := rows.Scan(&pid, &a.Approver.ID, &a.Approver.Name, &a.Decision, &a.Comment, &a.CreatedAt); err != nil {
			return nil, err
		}
		out[pid] = append(out[pid], a)
	}
	return out, rows.Err()
}

func (s *Store) promotions(ctx context.Context, where string, args []any, limit int) ([]Promotion, error) {
	return s.promotionPage(ctx, where, args, `p.created_at DESC, p.promotion_id DESC`, limit, 0)
}

func (s *Store) promotionPage(ctx context.Context, where string, args []any, order string, limit, offset int) ([]Promotion, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+promotionColumns+promotionFrom+` WHERE `+where+
		fmt.Sprintf(` ORDER BY %s LIMIT %d OFFSET %d`, order, limit, offset), args...)
	if err != nil {
		return nil, err
	}
	out := []Promotion{}
	var ids []uuid.UUID
	for rows.Next() {
		p, err := scanPromotion(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, p)
		ids = append(ids, p.ID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	approvals, err := loadApprovals(ctx, s.DB, ids)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Approvals = approvals[out[i].ID]
	}
	return out, nil
}

// Promotion returns one promotion.
func (s *Store) Promotion(ctx context.Context, tenantID, id uuid.UUID) (*Promotion, error) {
	list, err := s.promotions(ctx, `p.tenant_id = $1 AND p.promotion_id = $2`, []any{tenantID, id}, 1)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: promotion not found", ErrNotFound)
	}
	return &list[0], nil
}

// StatusDecided selects every promotion that is no longer pending.
const StatusDecided = "decided"

// PromotionFilter selects promotions.
type PromotionFilter struct {
	Status    string
	BuildID   *uuid.UUID
	Lifecycle *uuid.UUID
	Stage     string
	Build     string     // project: the build name
	Before    *uuid.UUID // only promotions older than this one, for the next page
	Limit     int
}

// Promotions lists promotions, newest first.
func (s *Store) Promotions(ctx context.Context, tenantID uuid.UUID, f PromotionFilter) ([]Promotion, error) {
	where := []string{"p.tenant_id = $1"}
	args := []any{tenantID}
	if f.Status == StatusDecided {
		where = append(where, "p.status <> 'pending'")
	} else if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("p.status = $%d", len(args)))
	}
	if f.BuildID != nil {
		args = append(args, *f.BuildID)
		where = append(where, fmt.Sprintf("p.build_id = $%d", len(args)))
	}
	if f.Lifecycle != nil {
		args = append(args, *f.Lifecycle)
		where = append(where, fmt.Sprintf("p.lifecycle_id = $%d", len(args)))
	}
	if f.Stage != "" {
		args = append(args, f.Stage)
		where = append(where, fmt.Sprintf("st.name = $%d", len(args)))
	}
	if f.Build != "" {
		args = append(args, f.Build)
		where = append(where, fmt.Sprintf("b.name = $%d", len(args)))
	}
	if f.Before != nil {
		args = append(args, *f.Before)
		where = append(where, fmt.Sprintf(`(p.created_at, p.promotion_id) <
			(SELECT o.created_at, o.promotion_id FROM promotions o WHERE o.tenant_id = $1 AND o.promotion_id = $%d)`, len(args)))
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	return s.promotions(ctx, strings.Join(where, " AND "), args, f.Limit)
}

// AwaitingQuery selects promotions that wait for someone's approval.
type AwaitingQuery struct {
	Search    string     // part of the project's name, in any case
	Team      *uuid.UUID // of the project
	Lifecycle *uuid.UUID
	Limit     int
	Offset    int
}

// AwaitingApproval returns the pending promotions this actor may approve and has
// not decided on, the longest waiting first, and how many there are. The conditions
// are those of forProject and mayApprove, which decide when the approval comes.
func (e *Engine) AwaitingApproval(ctx context.Context, tenantID uuid.UUID, actor Actor, f AwaitingQuery) ([]Promotion, int, error) {
	if actor.UserID == uuid.Nil {
		return []Promotion{}, 0, nil
	}
	const approvers = `CASE WHEN st.team_approves THEN COALESCE(t.approver_group_id, t.member_group_id, st.approver_group_id)
		ELSE st.approver_group_id END`
	const where = `p.tenant_id = $1 AND p.status = 'pending' AND 'approvals' = ANY(p.waiting_for)
		AND CASE WHEN (` + approvers + `) IS NULL THEN $3::boolean
			ELSE EXISTS (SELECT 1 FROM user_group_members m WHERE m.group_id = (` + approvers + `) AND m.user_id = $2) END
		AND NOT EXISTS (SELECT 1 FROM promotion_approvals a WHERE a.promotion_id = p.promotion_id AND a.approver_id = $2)
		AND (NOT st.separate_duties OR (p.requested_by IS DISTINCT FROM $2 AND b.created_by IS DISTINCT FROM $2
			AND NOT EXISTS (SELECT 1 FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
				WHERE ba.build_id = b.build_id AND a.uploaded_by = $2)))
		AND ($4 = '' OR strpos(lower(b.name), lower($4)) > 0)
		AND ($5::uuid IS NULL OR t.team_id = $5)
		AND ($6::uuid IS NULL OR p.lifecycle_id = $6)`
	args := []any{tenantID, actor.UserID, actor.Admin, strings.TrimSpace(f.Search), f.Team, f.Lifecycle}
	var total int
	if err := e.Store.DB.QueryRowContext(ctx, `SELECT COUNT(*)`+promotionFrom+` WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count promotions to approve: %w", err)
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 200
	}
	list, err := e.Store.promotionPage(ctx, where, args, `p.created_at, p.promotion_id`, f.Limit, max(f.Offset, 0))
	return list, total, err
}

// StageBoard is a stage's column on the board.
type StageBoard struct {
	Stage Stage `json:"stage"`
	// Projects are the current builds in the stage, one for each project, the
	// latest promotion first (at most maxBoardProjects; ProjectCount says how many
	// there are).
	Projects     []ProjectInStage `json:"projects"`
	ProjectCount int              `json:"project_count"`
	// Current and Previous are those of the project promoted last.
	Current  *Occupant `json:"current,omitempty"`
	Previous *Previous `json:"previous,omitempty"`
	// Pending are the newest waiting promotions; PendingCount says how many wait.
	Pending      []Promotion `json:"pending"`
	PendingCount int         `json:"pending_count"`
	Reached      int         `json:"reached"`
	// AtRisk is the number of current builds that are at risk.
	AtRisk int `json:"at_risk"`
}

// ProjectInStage is a project's current build in a stage, and the one before
// it, to which a rollback returns.
type ProjectInStage struct {
	Name     string    `json:"name"`
	Current  Occupant  `json:"current"`
	Previous *Previous `json:"previous,omitempty"`
}

// Occupant is a build in a stage.
type Occupant struct {
	Build       BuildRef  `json:"build"`
	Since       time.Time `json:"since"`
	Kind        string    `json:"kind"`
	PromotionID uuid.UUID `json:"promotion_id"`
	// AtRiskSince is set while the build does not pass the stage's policy any more;
	// Problems are the checks that fail.
	AtRiskSince *time.Time `json:"at_risk_since,omitempty"`
	Problems    []Check    `json:"problems,omitempty"`
}

// Previous is the build a rollback returns to.
type Previous struct {
	Build BuildRef `json:"build"`
}

// BoardBuild is a recent build of the lifecycle and the stages it reached.
type BoardBuild struct {
	BuildRef
	Stages []string `json:"stages"`
}

// Board is a lifecycle at a glance.
type Board struct {
	Lifecycle Lifecycle    `json:"lifecycle"`
	Projects  []string     `json:"projects"` // the build names that follow the lifecycle
	Stages    []StageBoard `json:"stages"`
	Builds    []BoardBuild `json:"builds"`
	Recent    []Promotion  `json:"recent"`
}

const (
	maxBoardProjects = 200  // per stage
	maxProjectNames  = 1000 // to choose from
)

// Board returns a lifecycle's stages with each project's current and previous
// build, pending promotions, its recent builds and recent decisions. project
// limits all of them to one project; empty means all.
func (s *Store) Board(ctx context.Context, tenantID uuid.UUID, idOrName, project string) (*Board, error) {
	l, err := s.Get(ctx, tenantID, idOrName)
	if err != nil {
		return nil, err
	}
	b := &Board{Lifecycle: *l, Projects: []string{}, Stages: []StageBoard{}, Builds: []BoardBuild{}}
	if err := s.DB.QueryRowContext(ctx, `SELECT ARRAY(SELECT name FROM builds WHERE tenant_id = $1 AND lifecycle_id = $2
		GROUP BY name ORDER BY name LIMIT $3)`, tenantID, l.ID, maxProjectNames).Scan(pq.Array(&b.Projects)); err != nil {
		return nil, err
	}
	const ofProject = ` AND ($3 = '' OR b.name = $3)`
	pending, err := s.promotions(ctx, `p.tenant_id = $1 AND p.lifecycle_id = $2 AND p.status = 'pending'`+ofProject,
		[]any{tenantID, l.ID, project}, 200)
	if err != nil {
		return nil, err
	}
	inStage, err := s.projectsInStages(ctx, tenantID, l.ID, project)
	if err != nil {
		return nil, err
	}
	for _, st := range l.Stages {
		col := StageBoard{Stage: st, Projects: []ProjectInStage{}, Pending: []Promotion{}}
		if in := inStage[st.ID]; in != nil {
			col.Projects, col.ProjectCount = in.list, in.total
			col.Current, col.Previous = &in.list[0].Current, in.list[0].Previous
		}
		for _, p := range pending {
			if p.StageID == st.ID {
				col.Pending = append(col.Pending, p)
			}
		}
		if err := s.DB.QueryRowContext(ctx, `
			SELECT (SELECT COUNT(*) FROM build_stages bs JOIN builds b ON b.build_id = bs.build_id
					WHERE bs.tenant_id = $1 AND bs.stage_id = $2`+ofProject+`),
				(SELECT COUNT(*) FROM promotions p JOIN builds b ON b.build_id = p.build_id
					WHERE p.tenant_id = $1 AND p.stage_id = $2 AND p.status = 'pending'`+ofProject+`),
				(SELECT COUNT(*) FROM stage_current_builds c JOIN stage_build_checks k ON k.stage_id = c.stage_id AND k.build_id = c.build_id
					WHERE c.tenant_id = $1 AND c.stage_id = $2 AND k.at_risk_since IS NOT NULL AND ($3 = '' OR c.build_name = $3))`,
			tenantID, st.ID, project).Scan(&col.Reached, &col.PendingCount, &col.AtRisk); err != nil {
			return nil, err
		}
		b.Stages = append(b.Stages, col)
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status, b.ci_verified, b.started_at,
			ARRAY(SELECT ls.name FROM build_stages bs JOIN lifecycle_stages ls ON ls.stage_id = bs.stage_id
				WHERE bs.build_id = b.build_id ORDER BY ls.position)
		FROM builds b WHERE b.tenant_id = $1 AND b.lifecycle_id = $2`+ofProject+`
		ORDER BY b.started_at DESC LIMIT 20`, tenantID, l.ID, project)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var bb BoardBuild
		if err := rows.Scan(&bb.ID, &bb.Name, &bb.Number, &bb.Version, &bb.Status, &bb.CIVerified, &bb.StartedAt,
			pq.Array(&bb.Stages)); err != nil {
			rows.Close()
			return nil, err
		}
		if bb.Stages == nil {
			bb.Stages = []string{}
		}
		b.Builds = append(b.Builds, bb)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	b.Recent, err = s.promotions(ctx, `p.tenant_id = $1 AND p.lifecycle_id = $2 AND p.status <> 'pending'`+ofProject,
		[]any{tenantID, l.ID, project}, 25)
	return b, err
}

type stageProjects struct {
	list  []ProjectInStage
	total int
}

// projectsInStages returns the current builds in each stage of a lifecycle.
func (s *Store) projectsInStages(ctx context.Context, tenantID, lifecycleID uuid.UUID, project string) (map[uuid.UUID]*stageProjects, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT c.stage_id, c.total, c.build_name, c.promotion_id, p.kind, c.since,
			b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status, b.ci_verified, b.started_at,
			v.build_id, COALESCE(v.name, ''), COALESCE(v.number, ''), COALESCE(v.version, ''), COALESCE(v.status, ''),
			COALESCE(v.ci_verified, false), COALESCE(v.started_at, b.started_at), k.at_risk_since, k.problems
		FROM (SELECT x.*, row_number() OVER (PARTITION BY x.stage_id ORDER BY x.since DESC, x.build_name) AS n,
				COUNT(*) OVER (PARTITION BY x.stage_id) AS total
			FROM stage_current_builds x JOIN lifecycle_stages s ON s.stage_id = x.stage_id
			WHERE x.tenant_id = $1 AND s.lifecycle_id = $2 AND ($3 = '' OR x.build_name = $3)) c
		JOIN builds b ON b.build_id = c.build_id
		JOIN promotions p ON p.promotion_id = c.promotion_id
		LEFT JOIN builds v ON v.build_id = c.previous_build_id
		LEFT JOIN stage_build_checks k ON k.stage_id = c.stage_id AND k.build_id = c.build_id
		WHERE c.n <= $4 ORDER BY c.stage_id, c.n`, tenantID, lifecycleID, project, maxBoardProjects)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]*stageProjects{}
	for rows.Next() {
		var stage uuid.UUID
		var total int
		var in ProjectInStage
		var before BuildRef
		var beforeID uuid.NullUUID
		c := &in.Current
		if err := rows.Scan(&stage, &total, &in.Name, &c.PromotionID, &c.Kind, &c.Since,
			&c.Build.ID, &c.Build.Name, &c.Build.Number, &c.Build.Version, &c.Build.Status, &c.Build.CIVerified, &c.Build.StartedAt,
			&beforeID, &before.Name, &before.Number, &before.Version, &before.Status, &before.CIVerified, &before.StartedAt,
			&c.AtRiskSince, checksJSON{&c.Problems}); err != nil {
			return nil, err
		}
		if beforeID.Valid {
			before.ID = beforeID.UUID
			in.Previous = &Previous{Build: before}
		}
		if out[stage] == nil {
			out[stage] = &stageProjects{total: total}
		}
		out[stage].list = append(out[stage].list, in)
	}
	return out, rows.Err()
}

// CurrentArtifact returns the artifact named name of a stage's current build: a
// stable address for "the release firmware" that moves with promotions and
// rollbacks. project (a build name) may be empty while only one project's
// current build has an artifact with this name.
func (s *Store) CurrentArtifact(ctx context.Context, tenantID uuid.UUID, lifecycle, stage, name, project string) (uuid.UUID, error) {
	l, err := s.Get(ctx, tenantID, lifecycle)
	if err != nil {
		return uuid.Nil, err
	}
	st, ok := l.StageNamed(stage)
	if !ok {
		return uuid.Nil, fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT DISTINCT ON (c.build_name) a.artifact_id
		FROM stage_current_builds c
		JOIN build_artifacts ba ON ba.build_id = c.build_id
		JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE c.tenant_id = $1 AND c.stage_id = $2 AND a.name = $3 AND ($4 = '' OR c.build_name = $4)
		ORDER BY c.build_name, a.version DESC LIMIT 2`, tenantID, st.ID, name, project)
	if err != nil {
		return uuid.Nil, err
	}
	defer rows.Close()
	var found []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return uuid.Nil, err
		}
		found = append(found, id)
	}
	if err := rows.Err(); err != nil {
		return uuid.Nil, err
	}
	switch len(found) {
	case 0:
		return uuid.Nil, fmt.Errorf("%w: no current build in %s has an artifact named %q", ErrNotFound, st.Name, name)
	case 1:
		return found[0], nil
	}
	return uuid.Nil, fmt.Errorf("%w: several projects in %s have an artifact named %q: add ?build= with the build name", ErrConflict, st.Name, name)
}

// Approvers returns the users who may approve a promotion: its stage's
// approver group, less those that separation of duties excludes. nil means
// the stage has no approver group (administrators approve).
func (e *Engine) Approvers(ctx context.Context, tenantID uuid.UUID, p *Promotion) ([]uuid.UUID, error) {
	l, err := e.Store.Get(ctx, tenantID, p.LifecycleID.String())
	if err != nil {
		return nil, err
	}
	st, ok := l.StageNamed(p.Stage)
	if !ok {
		return nil, nil
	}
	if st, err = st.forProject(ctx, e.Store.DB, tenantID, p.Build.Name); err != nil || st.ApproverGroup == nil {
		return nil, err
	}
	b, err := loadBuild(ctx, e.Store.DB, tenantID, p.Build.ID, false)
	if err != nil {
		return nil, err
	}
	var requester uuid.NullUUID
	if p.RequestedBy != nil {
		requester = uuid.NullUUID{UUID: p.RequestedBy.ID, Valid: true}
	}
	rows, err := e.Store.DB.QueryContext(ctx, `SELECT m.user_id FROM user_group_members m JOIN users u ON u.user_id = m.user_id
		WHERE m.group_id = $1 AND u.is_active LIMIT 100`, st.ApproverGroup.ID)
	if err != nil {
		return nil, err
	}
	var members []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		members = append(members, id)
	}
	rows.Close()
	out := []uuid.UUID{}
	for _, id := range members {
		if err := mayApprove(ctx, e.Store.DB, Actor{UserID: id}, st, b, requester); err == nil {
			out = append(out, id)
		} else if !errors.Is(err, ErrForbidden) {
			return nil, err
		}
	}
	return out, nil
}
