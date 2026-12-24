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
	p.requested_by, COALESCE(u.username, ''), p.created_at, p.decided_at`

const promotionFrom = ` FROM promotions p
	JOIN builds b ON b.build_id = p.build_id
	JOIN lifecycles l ON l.lifecycle_id = p.lifecycle_id
	JOIN lifecycle_stages st ON st.stage_id = p.stage_id
	LEFT JOIN users u ON u.user_id = p.requested_by`

func scanPromotion(row interface{ Scan(...any) error }) (Promotion, error) {
	var p Promotion
	var checks []byte
	var requester uuid.NullUUID
	var requesterName string
	var decided sql.NullTime
	err := row.Scan(&p.ID, &p.Build.ID, &p.Build.Name, &p.Build.Number, &p.Build.Version, &p.Build.Status,
		&p.Build.CIVerified, &p.Build.StartedAt, &p.LifecycleID, &p.Lifecycle, &p.StageID, &p.Stage, &p.ApprovalsNeeded,
		&p.Kind, &p.Status, pq.Array(&p.WaitingFor), &checks, &p.Reason, &requester, &requesterName, &p.CreatedAt, &decided)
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
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, `SELECT `+promotionColumns+promotionFrom+` WHERE `+where+
		fmt.Sprintf(` ORDER BY p.created_at DESC LIMIT $%d`, len(args)), args...)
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

// PromotionFilter selects promotions.
type PromotionFilter struct {
	Status    string
	BuildID   *uuid.UUID
	Lifecycle *uuid.UUID
	Stage     string
	Limit     int
}

// Promotions lists promotions, newest first.
func (s *Store) Promotions(ctx context.Context, tenantID uuid.UUID, f PromotionFilter) ([]Promotion, error) {
	where := []string{"p.tenant_id = $1"}
	args := []any{tenantID}
	if f.Status != "" {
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
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	return s.promotions(ctx, strings.Join(where, " AND "), args, f.Limit)
}

// AwaitingApproval returns the pending promotions this actor may approve.
func (e *Engine) AwaitingApproval(ctx context.Context, tenantID uuid.UUID, actor Actor) ([]Promotion, error) {
	list, err := e.Store.promotions(ctx, `p.tenant_id = $1 AND p.status = 'pending' AND 'approvals' = ANY(p.waiting_for)`,
		[]any{tenantID}, 200)
	if err != nil {
		return nil, err
	}
	out := []Promotion{}
	cache := map[uuid.UUID]*Lifecycle{}
	for _, p := range list {
		if votedBy(p.Approvals, actor.UserID) {
			continue
		}
		l, ok := cache[p.LifecycleID]
		if !ok {
			if l, err = e.Store.Get(ctx, tenantID, p.LifecycleID.String()); err != nil {
				return nil, err
			}
			cache[p.LifecycleID] = l
		}
		st, ok := l.StageNamed(p.Stage)
		if !ok {
			continue
		}
		b, err := loadBuild(ctx, e.Store.DB, tenantID, p.Build.ID, false)
		if err != nil {
			return nil, err
		}
		var requester uuid.NullUUID
		if p.RequestedBy != nil {
			requester = uuid.NullUUID{UUID: p.RequestedBy.ID, Valid: true}
		}
		err = mayApprove(ctx, e.Store.DB, actor, st, b, requester)
		switch {
		case err == nil:
			out = append(out, p)
		case !errors.Is(err, ErrForbidden):
			return nil, err
		}
	}
	return out, nil
}

func votedBy(list []Approval, user uuid.UUID) bool {
	for _, a := range list {
		if a.Approver.ID == user {
			return true
		}
	}
	return false
}

// StageBoard is a stage's column on the board.
type StageBoard struct {
	Stage    Stage       `json:"stage"`
	Current  *Occupant   `json:"current,omitempty"`
	Previous *Occupant   `json:"previous,omitempty"`
	Pending  []Promotion `json:"pending"`
	Reached  int         `json:"reached"`
}

// Occupant is a build in a stage.
type Occupant struct {
	Build       BuildRef  `json:"build"`
	Since       time.Time `json:"since"`
	Kind        string    `json:"kind"`
	PromotionID uuid.UUID `json:"promotion_id"`
}

// BoardBuild is a recent build of the lifecycle and the stages it reached.
type BoardBuild struct {
	BuildRef
	Stages []string `json:"stages"`
}

// Board is a lifecycle at a glance.
type Board struct {
	Lifecycle Lifecycle    `json:"lifecycle"`
	Stages    []StageBoard `json:"stages"`
	Builds    []BoardBuild `json:"builds"`
	Recent    []Promotion  `json:"recent"`
}

// Board returns a lifecycle's stages with their current and previous
// builds, pending promotions, its recent builds and recent decisions.
func (s *Store) Board(ctx context.Context, tenantID uuid.UUID, idOrName string) (*Board, error) {
	l, err := s.Get(ctx, tenantID, idOrName)
	if err != nil {
		return nil, err
	}
	b := &Board{Lifecycle: *l, Stages: []StageBoard{}, Builds: []BoardBuild{}}
	pending, err := s.promotions(ctx, `p.tenant_id = $1 AND p.lifecycle_id = $2 AND p.status = 'pending'`, []any{tenantID, l.ID}, 200)
	if err != nil {
		return nil, err
	}
	for _, st := range l.Stages {
		col := StageBoard{Stage: st, Pending: []Promotion{}}
		occ, err := s.occupants(ctx, tenantID, st.ID)
		if err != nil {
			return nil, err
		}
		if len(occ) > 0 {
			col.Current = &occ[0]
		}
		if len(occ) > 1 {
			col.Previous = &occ[1]
		}
		for _, p := range pending {
			if p.StageID == st.ID {
				col.Pending = append(col.Pending, p)
			}
		}
		if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM build_stages WHERE stage_id = $1`, st.ID).Scan(&col.Reached); err != nil {
			return nil, err
		}
		b.Stages = append(b.Stages, col)
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status, b.ci_verified, b.started_at,
			ARRAY(SELECT ls.name FROM build_stages bs JOIN lifecycle_stages ls ON ls.stage_id = bs.stage_id
				WHERE bs.build_id = b.build_id ORDER BY ls.position)
		FROM builds b WHERE b.tenant_id = $1 AND b.lifecycle_id = $2
		ORDER BY b.started_at DESC LIMIT 20`, tenantID, l.ID)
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
	b.Recent, err = s.promotions(ctx, `p.tenant_id = $1 AND p.lifecycle_id = $2 AND p.status <> 'pending'`, []any{tenantID, l.ID}, 25)
	return b, err
}

// occupants are the builds in a stage, latest promotion first (at most two
// distinct builds).
func (s *Store) occupants(ctx context.Context, tenantID, stageID uuid.UUID) ([]Occupant, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT p.promotion_id, p.kind, p.decided_at, b.build_id, b.name, b.number, COALESCE(b.version, ''), b.status,
			b.ci_verified, b.started_at
		FROM promotions p JOIN builds b ON b.build_id = p.build_id
		WHERE p.tenant_id = $1 AND p.stage_id = $2 AND p.status = 'promoted'
			AND EXISTS (SELECT 1 FROM build_stages bs WHERE bs.build_id = p.build_id AND bs.stage_id = p.stage_id)
		ORDER BY p.decided_at DESC LIMIT 20`, tenantID, stageID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Occupant
	seen := map[uuid.UUID]bool{}
	for rows.Next() && len(out) < 2 {
		var o Occupant
		if err := rows.Scan(&o.PromotionID, &o.Kind, &o.Since, &o.Build.ID, &o.Build.Name, &o.Build.Number, &o.Build.Version,
			&o.Build.Status, &o.Build.CIVerified, &o.Build.StartedAt); err != nil {
			return nil, err
		}
		if !seen[o.Build.ID] {
			seen[o.Build.ID] = true
			out = append(out, o)
		}
	}
	return out, rows.Err()
}

// CurrentArtifact returns the artifact named name of a stage's current
// build: a stable address for "the release firmware" that moves with
// promotions and rollbacks.
func (s *Store) CurrentArtifact(ctx context.Context, tenantID uuid.UUID, lifecycle, stage, name string) (uuid.UUID, error) {
	l, err := s.Get(ctx, tenantID, lifecycle)
	if err != nil {
		return uuid.Nil, err
	}
	st, ok := l.StageNamed(stage)
	if !ok {
		return uuid.Nil, fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
	}
	cur, _, err := currentBuild(ctx, s.DB, tenantID, st.ID)
	if err != nil {
		return uuid.Nil, err
	}
	if cur == uuid.Nil {
		return uuid.Nil, fmt.Errorf("%w: %s has no build yet", ErrNotFound, st.Name)
	}
	var id uuid.UUID
	err = s.DB.QueryRowContext(ctx, `
		SELECT a.artifact_id FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE ba.build_id = $1 AND a.name = $2 ORDER BY a.version DESC LIMIT 1`, cur, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("%w: the current build of %s has no artifact named %q", ErrNotFound, st.Name, name)
	}
	return id, err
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
	if !ok || st.ApproverGroup == nil {
		return nil, nil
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
