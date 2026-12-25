package promotion

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Store keeps lifecycles, promotions and stage views.
type Store struct {
	DB *sql.DB
}

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (s *Store) inTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func pqCode(err error) string {
	var pe *pq.Error
	if errors.As(err, &pe) {
		return string(pe.Code)
	}
	return ""
}

// ---- lifecycles -----------------------------------------------------------

// List returns the tenant's lifecycles with their stages.
func (s *Store) List(ctx context.Context, tenantID uuid.UUID) ([]Lifecycle, error) {
	return s.lifecycles(ctx, s.DB, tenantID, "")
}

// Get returns a lifecycle by ID or name.
func (s *Store) Get(ctx context.Context, tenantID uuid.UUID, idOrName string) (*Lifecycle, error) {
	return s.get(ctx, s.DB, tenantID, idOrName)
}

func (s *Store) get(ctx context.Context, q querier, tenantID uuid.UUID, idOrName string) (*Lifecycle, error) {
	list, err := s.lifecycles(ctx, q, tenantID, idOrName)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: lifecycle %q does not exist", ErrNotFound, idOrName)
	}
	return &list[0], nil
}

func (s *Store) lifecycles(ctx context.Context, q querier, tenantID uuid.UUID, idOrName string) ([]Lifecycle, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT l.lifecycle_id, l.name, l.description, l.created_at, l.updated_at,
			(SELECT COUNT(*) FROM builds b WHERE b.lifecycle_id = l.lifecycle_id)
		FROM lifecycles l
		WHERE l.tenant_id = $1 AND ($2 = '' OR l.name = $2 OR l.lifecycle_id::text = $2)
		ORDER BY l.name`, tenantID, idOrName)
	if err != nil {
		return nil, err
	}
	var out []Lifecycle
	index := map[uuid.UUID]int{}
	for rows.Next() {
		var l Lifecycle
		if err := rows.Scan(&l.ID, &l.Name, &l.Description, &l.CreatedAt, &l.UpdatedAt, &l.BuildCount); err != nil {
			rows.Close()
			return nil, err
		}
		l.Stages = []Stage{}
		index[l.ID] = len(out)
		out = append(out, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	ids := make([]uuid.UUID, 0, len(out))
	for _, l := range out {
		ids = append(ids, l.ID)
	}
	rows, err = q.QueryContext(ctx, `
		SELECT s.lifecycle_id, s.stage_id, s.name, s.position, s.upstream, s.upstream_mode, s.requirements,
			s.min_soak_seconds, s.approvals, s.approver_group_id, COALESCE(ag.display_name, ''),
			s.promoter_group_id, COALESCE(pg.display_name, ''), s.separate_duties, s.auto_promote,
			s.team_approves, s.team_promotes, s.product_release, s.ota_channel, s.ota_start_percentage
		FROM lifecycle_stages s
		LEFT JOIN user_groups ag ON ag.group_id = s.approver_group_id
		LEFT JOIN user_groups pg ON pg.group_id = s.promoter_group_id
		WHERE s.tenant_id = $1 AND s.lifecycle_id = ANY($2)
		ORDER BY s.lifecycle_id, s.position, s.name`, tenantID, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	stageAt := map[uuid.UUID][2]int{}
	for rows.Next() {
		var lid uuid.UUID
		var st Stage
		var ag, pg uuid.NullUUID
		var agName, pgName string
		if err := rows.Scan(&lid, &st.ID, &st.Name, &st.Position, pq.Array(&st.Upstream), &st.UpstreamMode,
			pq.Array(&st.Requirements), &st.MinSoakSeconds, &st.Approvals, &ag, &agName, &pg, &pgName,
			&st.SeparateDuties, &st.AutoPromote, &st.TeamApproves, &st.TeamPromotes,
			&st.ProductRelease, &st.OTAChannel, &st.OTAStartPercentage); err != nil {
			rows.Close()
			return nil, err
		}
		if ag.Valid {
			st.ApproverGroup = &Ref{ID: ag.UUID, Name: agName}
		}
		if pg.Valid {
			st.PromoterGroup = &Ref{ID: pg.UUID, Name: pgName}
		}
		if st.Upstream == nil {
			st.Upstream = []string{}
		}
		if st.Requirements == nil {
			st.Requirements = []string{}
		}
		st.Views = []Ref{}
		i := index[lid]
		stageAt[st.ID] = [2]int{i, len(out[i].Stages)}
		out[i].Stages = append(out[i].Stages, st)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.QueryContext(ctx, `
		SELECT v.stage_id, r.repository_id, r.name FROM stage_views v
		JOIN repositories r ON r.repository_id = v.repository_id
		JOIN lifecycle_stages s ON s.stage_id = v.stage_id
		WHERE v.tenant_id = $1 AND s.lifecycle_id = ANY($2) ORDER BY r.name`, tenantID, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid uuid.UUID
		var r Ref
		if err := rows.Scan(&sid, &r.ID, &r.Name); err != nil {
			return nil, err
		}
		if at, ok := stageAt[sid]; ok {
			out[at[0]].Stages[at[1]].Views = append(out[at[0]].Stages[at[1]].Views, r)
		}
	}
	return out, rows.Err()
}

// checkGroups makes sure the groups a lifecycle names are the tenant's.
func checkGroups(ctx context.Context, q querier, tenantID uuid.UUID, stages []StageInput) error {
	var groups []*uuid.UUID
	for _, s := range stages {
		groups = append(groups, s.ApproverGroupID, s.PromoterGroupID)
	}
	return groupsExist(ctx, q, tenantID, "a stage", groups...)
}

func groupsExist(ctx context.Context, q querier, tenantID uuid.UUID, what string, groups ...*uuid.UUID) error {
	want := map[uuid.UUID]bool{}
	for _, g := range groups {
		if g != nil {
			want[*g] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_groups WHERE tenant_id = $1 AND group_id = ANY($2)`,
		tenantID, pq.Array(ids)).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return invalid("%s names a group that does not exist", what)
	}
	return nil
}

// Create adds a lifecycle.
func (s *Store) Create(ctx context.Context, tenantID, actor uuid.UUID, in LifecycleInput) (*Lifecycle, error) {
	in, err := in.Normalize()
	if err != nil {
		return nil, err
	}
	var out *Lifecycle
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := checkGroups(ctx, tx, tenantID, in.Stages); err != nil {
			return err
		}
		var id uuid.UUID
		err := tx.QueryRowContext(ctx, `
			INSERT INTO lifecycles (tenant_id, name, description, created_by) VALUES ($1, $2, $3, $4) RETURNING lifecycle_id`,
			tenantID, in.Name, in.Description, nullUUID(actor)).Scan(&id)
		if pqCode(err) == "23505" {
			return fmt.Errorf("%w: a lifecycle named %q already exists", ErrConflict, in.Name)
		}
		if err != nil {
			return err
		}
		if err := saveStages(ctx, tx, tenantID, id, in.Stages); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, tenantID, id.String())
		return err
	})
	return out, err
}

// Update replaces a lifecycle's name, description and stages. A stage keeps
// its history while its name stays; one with promotions cannot be removed.
func (s *Store) Update(ctx context.Context, tenantID uuid.UUID, idOrName string, in LifecycleInput) (*Lifecycle, error) {
	in, err := in.Normalize()
	if err != nil {
		return nil, err
	}
	var out *Lifecycle
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.get(ctx, tx, tenantID, idOrName)
		if err != nil {
			return err
		}
		if err := checkGroups(ctx, tx, tenantID, in.Stages); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE lifecycles SET name = $3, description = $4, updated_at = now()
			WHERE tenant_id = $1 AND lifecycle_id = $2`, tenantID, cur.ID, in.Name, in.Description)
		if pqCode(err) == "23505" {
			return fmt.Errorf("%w: a lifecycle named %q already exists", ErrConflict, in.Name)
		}
		if err != nil {
			return err
		}
		keep := map[string]bool{}
		for _, st := range in.Stages {
			keep[st.Name] = true
		}
		for _, st := range cur.Stages {
			if keep[st.Name] {
				continue
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM lifecycle_stages WHERE tenant_id = $1 AND stage_id = $2`, tenantID, st.ID)
			if pqCode(err) == "23503" {
				return fmt.Errorf("%w: stage %q has promotions and cannot be removed", ErrConflict, st.Name)
			}
			if err != nil {
				return err
			}
		}
		if err := saveStages(ctx, tx, tenantID, cur.ID, in.Stages); err != nil {
			return err
		}
		out, err = s.get(ctx, tx, tenantID, cur.ID.String())
		return err
	})
	return out, err
}

func saveStages(ctx context.Context, tx *sql.Tx, tenantID, lifecycleID uuid.UUID, stages []StageInput) error {
	for i, st := range stages {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO lifecycle_stages (tenant_id, lifecycle_id, name, position, upstream, upstream_mode, requirements,
				min_soak_seconds, approvals, approver_group_id, promoter_group_id, separate_duties, auto_promote,
				team_approves, team_promotes, product_release, ota_channel, ota_start_percentage)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
			ON CONFLICT (lifecycle_id, name) DO UPDATE SET position = EXCLUDED.position, upstream = EXCLUDED.upstream,
				upstream_mode = EXCLUDED.upstream_mode, requirements = EXCLUDED.requirements,
				min_soak_seconds = EXCLUDED.min_soak_seconds, approvals = EXCLUDED.approvals,
				approver_group_id = EXCLUDED.approver_group_id, promoter_group_id = EXCLUDED.promoter_group_id,
				separate_duties = EXCLUDED.separate_duties, auto_promote = EXCLUDED.auto_promote,
				team_approves = EXCLUDED.team_approves, team_promotes = EXCLUDED.team_promotes,
				product_release = EXCLUDED.product_release, ota_channel = EXCLUDED.ota_channel,
				ota_start_percentage = EXCLUDED.ota_start_percentage`,
			tenantID, lifecycleID, st.Name, i, pq.Array(st.Upstream), st.UpstreamMode, pq.Array(st.Requirements),
			st.MinSoakSeconds, st.Approvals, st.ApproverGroupID, st.PromoterGroupID, *st.SeparateDuties, st.AutoPromote,
			st.TeamApproves, st.TeamPromotes, st.ProductRelease, st.OTAChannel, st.OTAStartPercentage)
		if err != nil {
			return err
		}
	}
	return nil
}

// Delete removes a lifecycle that has no promotions. Its builds stay.
func (s *Store) Delete(ctx context.Context, tenantID uuid.UUID, idOrName string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.get(ctx, tx, tenantID, idOrName)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM lifecycles WHERE tenant_id = $1 AND lifecycle_id = $2`, tenantID, cur.ID)
		if pqCode(err) == "23503" {
			return fmt.Errorf("%w: lifecycle %q has promotions and cannot be deleted", ErrConflict, cur.Name)
		}
		return err
	})
}

// ---- stage views ----------------------------------------------------------

// SetView makes a virtual repository serve only artifacts of builds that
// reached the stage (or a stage after it).
func (s *Store) SetView(ctx context.Context, tenantID, repositoryID uuid.UUID, lifecycle, stage string) error {
	l, err := s.Get(ctx, tenantID, lifecycle)
	if err != nil {
		return err
	}
	st, ok := l.StageNamed(stage)
	if !ok {
		return fmt.Errorf("%w: lifecycle %q has no stage %q", ErrNotFound, l.Name, stage)
	}
	var kind string
	err = s.DB.QueryRowContext(ctx, `SELECT COALESCE(settings->>'repository_type', '') FROM repositories
		WHERE tenant_id = $1 AND repository_id = $2`, tenantID, repositoryID).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: repository not found", ErrNotFound)
	}
	if err != nil {
		return err
	}
	if kind != "virtual" {
		return invalid("only a virtual repository can be a stage view: create one whose members hold the builds' artifacts")
	}
	_, err = s.DB.ExecContext(ctx, `
		INSERT INTO stage_views (repository_id, tenant_id, stage_id) VALUES ($1, $2, $3)
		ON CONFLICT (repository_id) DO UPDATE SET stage_id = EXCLUDED.stage_id, created_at = now()`,
		repositoryID, tenantID, st.ID)
	return err
}

// ClearView makes the repository an ordinary virtual repository again.
func (s *Store) ClearView(ctx context.Context, tenantID, repositoryID uuid.UUID) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM stage_views WHERE tenant_id = $1 AND repository_id = $2`, tenantID, repositoryID)
	return err
}

// View says which stage a repository serves, if any.
type View struct {
	Lifecycle string `json:"lifecycle"`
	Stage     string `json:"stage"`
}

// ViewOf returns the stage view of a repository, or nil.
func (s *Store) ViewOf(ctx context.Context, tenantID, repositoryID uuid.UUID) (*View, error) {
	var v View
	err := s.DB.QueryRowContext(ctx, `
		SELECT l.name, st.name FROM stage_views v
		JOIN lifecycle_stages st ON st.stage_id = v.stage_id
		JOIN lifecycles l ON l.lifecycle_id = st.lifecycle_id
		WHERE v.tenant_id = $1 AND v.repository_id = $2`, tenantID, repositoryID).Scan(&v.Lifecycle, &v.Stage)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

// ViewArtifacts returns, for a stage view, the IDs of the artifacts it may
// serve and their checksums; ok is false when the repository is not a stage view.
func (s *Store) ViewArtifacts(ctx context.Context, tenantID, repositoryID uuid.UUID) (allowed map[uuid.UUID]bool, digests map[string]bool, ok bool, err error) {
	v, err := s.ViewOf(ctx, tenantID, repositoryID)
	if err != nil || v == nil {
		return nil, nil, false, err
	}
	l, err := s.Get(ctx, tenantID, v.Lifecycle)
	if err != nil {
		return nil, nil, true, err
	}
	var ids []uuid.UUID
	for _, st := range l.Downstream(v.Stage) {
		ids = append(ids, st.ID)
	}
	// The build's artifacts, and the platform images of the multi-platform
	// container images among them (pushed by digest, not linked to the build).
	rows, err := s.DB.QueryContext(ctx, `
		WITH linked AS (
			SELECT DISTINCT a.artifact_id, a.repository_id, a.metadata, COALESCE(a.checksum, '') AS checksum
			FROM build_stages bs
			JOIN build_artifacts ba ON ba.build_id = bs.build_id
			JOIN artifacts a ON a.artifact_id = ba.artifact_id
			WHERE bs.tenant_id = $1 AND bs.stage_id = ANY($2))
		SELECT artifact_id, checksum FROM linked
		UNION
		SELECT c.artifact_id, COALESCE(c.checksum, '') FROM linked l
		JOIN artifacts c ON c.repository_id = l.repository_id AND c.tenant_id = $1
		WHERE l.metadata ? 'child_digests' AND l.metadata->'child_digests' ? c.checksum`, tenantID, pq.Array(ids))
	if err != nil {
		return nil, nil, true, err
	}
	defer rows.Close()
	allowed, digests = map[uuid.UUID]bool{}, map[string]bool{}
	for rows.Next() {
		var id uuid.UUID
		var sum string
		if err := rows.Scan(&id, &sum); err != nil {
			return nil, nil, true, err
		}
		allowed[id] = true
		if sum != "" {
			digests[sum] = true
		}
	}
	return allowed, digests, true, rows.Err()
}

// ---- helpers --------------------------------------------------------------

func nullUUID(id uuid.UUID) any {
	if id == uuid.Nil {
		return nil
	}
	return id
}

func inGroup(ctx context.Context, q querier, groupID, userID uuid.UUID) (bool, error) {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_group_members WHERE group_id = $1 AND user_id = $2)`,
		groupID, userID).Scan(&ok)
	return ok, err
}

func since(t time.Time, now time.Time) string {
	d := now.Sub(t).Round(time.Minute)
	if d < time.Minute {
		return "just now"
	}
	return humanDuration(d) + " ago"
}

func humanDuration(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return fmt.Sprintf("%d seconds", int(d.Seconds()))
}
