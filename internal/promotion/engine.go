package promotion

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/pipelinegate"
)

// Evaluator runs the policy check on one artifact (the same check as
// GET /policy/check), with the stage's extra requirements.
type Evaluator func(ctx context.Context, tenantID, artifactID uuid.UUID, req pipelinegate.Requirements) (pipelinegate.Result, error)

// Engine decides promotions.
type Engine struct {
	Store    *Store
	Evaluate Evaluator
	Now      func() time.Time
	// OnPending, if set, is told about promotions that wait for approvals.
	OnPending func(ctx context.Context, tenantID uuid.UUID, p *Promotion)
	kick      chan struct{}
}

// NewEngine creates an engine.
func NewEngine(store *Store, eval Evaluator) *Engine {
	return &Engine{Store: store, Evaluate: eval, Now: time.Now, kick: make(chan struct{}, 1)}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Kick asks the background loop to look at pending and automatic
// promotions now rather than at its next tick.
func (e *Engine) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// ---- builds as promotions see them -----------------------------------------

type buildRow struct {
	BuildRef
	lifecycleID uuid.NullUUID
	createdBy   uuid.NullUUID
	finishedAt  sql.NullTime
}

func loadBuild(ctx context.Context, q querier, tenantID, id uuid.UUID, lock bool) (buildRow, error) {
	var b buildRow
	query := `SELECT build_id, name, number, COALESCE(version, ''), status, ci_verified, started_at, lifecycle_id, created_by, finished_at
		FROM builds WHERE tenant_id = $1 AND build_id = $2`
	if lock {
		query += ` FOR UPDATE`
	}
	err := q.QueryRowContext(ctx, query, tenantID, id).Scan(&b.ID, &b.Name, &b.Number, &b.Version, &b.Status,
		&b.CIVerified, &b.StartedAt, &b.lifecycleID, &b.createdBy, &b.finishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return b, fmt.Errorf("%w: build not found", ErrNotFound)
	}
	return b, err
}

// reachedStages returns when the build entered each stage it is in.
func reachedStages(ctx context.Context, q querier, buildID uuid.UUID) (map[uuid.UUID]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT stage_id, entered_at FROM build_stages WHERE build_id = $1`, buildID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]time.Time{}
	for rows.Next() {
		var id uuid.UUID
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// currentBuild is the build of the stage's latest promotion that is still in
// the stage (a rollback withdraws a build).
func currentBuild(ctx context.Context, q querier, tenantID, stageID uuid.UUID) (uuid.UUID, time.Time, error) {
	var id uuid.UUID
	var started time.Time
	err := q.QueryRowContext(ctx, `
		SELECT p.build_id, b.started_at FROM promotions p JOIN builds b ON b.build_id = p.build_id
		WHERE p.tenant_id = $1 AND p.stage_id = $2 AND p.status = 'promoted'
			AND EXISTS (SELECT 1 FROM build_stages bs WHERE bs.build_id = p.build_id AND bs.stage_id = p.stage_id)
		ORDER BY p.decided_at DESC, p.created_at DESC LIMIT 1`, tenantID, stageID).Scan(&id, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, time.Time{}, nil
	}
	return id, started, err
}

// ---- the gate --------------------------------------------------------------

// evaluate runs a stage's gate for a build. approvals are the decisions on a
// stored promotion (nil for a dry run).
func (e *Engine) evaluate(ctx context.Context, q querier, tenantID uuid.UUID, b buildRow, l *Lifecycle, st *Stage,
	override bool, approvals []Approval, stored bool) ([]Check, error) {
	now := e.now()
	var checks []Check
	add := func(name, status, detail string) {
		checks = append(checks, Check{Name: name, Status: status, Detail: detail})
	}

	if !b.lifecycleID.Valid || b.lifecycleID.UUID != l.ID {
		add("lifecycle", CheckFail, "the build does not follow lifecycle "+l.Name)
		return checks, nil
	}
	add("lifecycle", CheckPass, "follows "+l.Name)

	switch b.Status {
	case "passed":
		add("build", CheckPass, "the CI build passed")
	case "running":
		add("build", CheckPending, "the CI build is still running")
	default:
		add("build", CheckFail, "the CI build "+b.Status)
	}

	reached, err := reachedStages(ctx, q, b.ID)
	if err != nil {
		return nil, err
	}
	byName := map[string]uuid.UUID{}
	for _, s := range l.Stages {
		byName[s.Name] = s.ID
	}
	var entered []time.Time
	var missing []string
	for _, u := range st.Upstream {
		if at, ok := reached[byName[u]]; ok {
			entered = append(entered, at)
		} else {
			missing = append(missing, u)
		}
	}
	switch {
	case len(st.Upstream) == 0:
		add("upstream", CheckPass, "entry stage")
	case st.UpstreamMode == "any" && len(entered) > 0:
		add("upstream", CheckPass, "reached "+strings.Join(present(st.Upstream, missing), ", "))
	case st.UpstreamMode == "all" && len(missing) == 0:
		add("upstream", CheckPass, "reached "+strings.Join(st.Upstream, ", "))
	case st.UpstreamMode == "any":
		add("upstream", CheckFail, "the build has not reached any of "+strings.Join(st.Upstream, ", "))
	default:
		add("upstream", CheckFail, "the build has not reached "+strings.Join(missing, ", "))
	}

	if st.MinSoakSeconds > 0 {
		soak := time.Duration(st.MinSoakSeconds) * time.Second
		var from time.Time
		switch {
		case len(st.Upstream) == 0 && b.finishedAt.Valid:
			from = b.finishedAt.Time
		case len(st.Upstream) == 0:
			from = time.Time{}
		case st.UpstreamMode == "any":
			from = earliest(entered)
		default:
			from = latest(entered)
		}
		switch {
		case from.IsZero():
			add("soak", CheckPending, "soaks for "+humanDuration(soak)+" once the build is ready")
		case now.Sub(from) >= soak:
			add("soak", CheckPass, "soaked for "+humanDuration(now.Sub(from).Round(time.Minute)))
		default:
			add("soak", CheckPending, fmt.Sprintf("soaks for %s, until %s", humanDuration(soak), from.Add(soak).UTC().Format(time.RFC3339)))
		}
	}

	if err := e.artifactChecks(ctx, q, tenantID, b.ID, st, add); err != nil {
		return nil, err
	}

	if override {
		for i := range checks {
			if checks[i].Status == CheckFail && checks[i].Name != "lifecycle" && !strings.HasPrefix(checks[i].Name, contentCheck) {
				checks[i].Status = CheckOverridden
			}
		}
	}

	if st.Approvals > 0 {
		who := "administrators"
		if st.ApproverGroup != nil {
			who = "group " + st.ApproverGroup.Name
		}
		var yes []string
		for _, a := range approvals {
			if a.Decision == "reject" {
				detail := "rejected by " + a.Approver.Name
				if a.Comment != "" {
					detail += ": " + a.Comment
				}
				add("approvals", CheckFail, detail)
				return checks, nil
			}
			yes = append(yes, a.Approver.Name)
		}
		switch {
		case len(yes) >= st.Approvals:
			add("approvals", CheckPass, "approved by "+strings.Join(yes, ", "))
		case !stored:
			add("approvals", CheckPending, fmt.Sprintf("needs %d approval(s) from %s", st.Approvals, who))
		default:
			add("approvals", CheckPending, fmt.Sprintf("%d of %d approvals from %s", len(yes), st.Approvals, who))
		}
	}
	return checks, nil
}

// contentCheck starts the name of the check that fails when an artifact is no
// longer what the build produced. An override does not cover it.
const contentCheck = "content: "

func (e *Engine) artifactChecks(ctx context.Context, q querier, tenantID, buildID uuid.UUID, st *Stage, add func(string, string, string)) error {
	rows, err := q.QueryContext(ctx, `
		SELECT a.artifact_id, a.name, COALESCE(a.version, ''), ba.checksum IS DISTINCT FROM a.checksum FROM build_artifacts ba
		JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE ba.build_id = $1 ORDER BY a.name, a.version LIMIT $2`, buildID, MaxArtifactChecks+1)
	if err != nil {
		return err
	}
	type art struct {
		id            uuid.UUID
		name, version string
		replaced      bool
	}
	var arts []art
	for rows.Next() {
		var a art
		if err := rows.Scan(&a.id, &a.name, &a.version, &a.replaced); err != nil {
			rows.Close()
			return err
		}
		arts = append(arts, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	switch {
	case len(arts) == 0:
		add("artifacts", CheckFail, "no artifacts are linked to the build")
		return nil
	case len(arts) > MaxArtifactChecks:
		add("artifacts", CheckFail, fmt.Sprintf("the build has more than %d artifacts", MaxArtifactChecks))
		return nil
	}
	req, _ := pipelinegate.ParseRequirements(strings.Join(st.Requirements, ","))
	what := "scan and vulnerabilities"
	if len(st.Requirements) > 0 {
		what += ", " + strings.Join(st.Requirements, ", ")
	}
	replaced := false
	for _, a := range arts {
		if a.replaced {
			replaced = true
			add(contentCheck+a.name+" "+a.version, CheckFail,
				"other content was uploaded under this version after the build linked it; upload it as a new version in a new build")
		}
	}
	if replaced {
		return nil
	}
	add("artifacts", CheckPass, fmt.Sprintf("%d artifact(s), checked for %s", len(arts), what))
	if e.Evaluate == nil {
		return nil
	}
	for _, a := range arts {
		res, err := e.Evaluate(ctx, tenantID, a.id, req)
		if err != nil {
			return fmt.Errorf("policy check of %s %s: %w", a.name, a.version, err)
		}
		status := map[string]string{
			pipelinegate.DecisionPass: CheckPass, pipelinegate.DecisionWarn: CheckWarn,
			pipelinegate.DecisionPending: CheckPending, pipelinegate.DecisionFail: CheckFail,
		}[res.Decision]
		if status == "" {
			status = CheckFail
		}
		var notes []string
		for _, c := range res.Checks {
			if c.Status == pipelinegate.StatusFail || c.Status == pipelinegate.StatusPending || c.Status == pipelinegate.StatusWarn {
				notes = append(notes, c.Name+": "+c.Detail)
			}
		}
		detail := strings.Join(notes, "; ")
		if detail == "" {
			detail = "meets the policy"
		}
		add("policy: "+a.name+" "+a.version, status, detail)
	}
	return nil
}

func present(all, missing []string) []string {
	skip := map[string]bool{}
	for _, m := range missing {
		skip[m] = true
	}
	var out []string
	for _, a := range all {
		if !skip[a] {
			out = append(out, a)
		}
	}
	return out
}

func earliest(ts []time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if out.IsZero() || t.Before(out) {
			out = t
		}
	}
	return out
}

func latest(ts []time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return out
}

// ---- requests --------------------------------------------------------------

// CheckResult is a dry run of a stage's gate.
type CheckResult struct {
	Stage      string   `json:"stage"`
	Status     string   `json:"status"` // promoted (would be), pending, failed
	WaitingFor []string `json:"waiting_for,omitempty"`
	Checks     []Check  `json:"checks"`
}

// Check runs a stage's gate for a build without promoting it.
func (e *Engine) Check(ctx context.Context, tenantID, buildID uuid.UUID, stage string) (*CheckResult, error) {
	b, err := loadBuild(ctx, e.Store.DB, tenantID, buildID, false)
	if err != nil {
		return nil, err
	}
	l, st, err := e.stageOf(ctx, e.Store.DB, tenantID, b, stage)
	if err != nil {
		return nil, err
	}
	checks, err := e.evaluate(ctx, e.Store.DB, tenantID, b, l, st, false, nil, false)
	if err != nil {
		return nil, err
	}
	status, waiting := Outcome(checks)
	return &CheckResult{Stage: st.Name, Status: status, WaitingFor: waiting, Checks: checks}, nil
}

func (e *Engine) stageOf(ctx context.Context, q querier, tenantID uuid.UUID, b buildRow, stage string) (*Lifecycle, *Stage, error) {
	if !b.lifecycleID.Valid {
		return nil, nil, invalid("build %s #%s follows no lifecycle: give one when the build starts", b.Name, b.Number)
	}
	l, err := e.Store.get(ctx, q, tenantID, b.lifecycleID.UUID.String())
	if err != nil {
		return nil, nil, err
	}
	st, ok := l.StageNamed(strings.ToLower(strings.TrimSpace(stage)))
	if !ok {
		return nil, nil, fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
	}
	return l, st, nil
}

// mayPromote: a stage with a promoter group takes requests from its members
// (and administrators); SecureStor itself may promote automatically.
func mayPromote(ctx context.Context, q querier, actor Actor, st *Stage) error {
	if actor.UserID == uuid.Nil || actor.Admin || st.PromoterGroup == nil {
		return nil
	}
	ok, err := inGroup(ctx, q, st.PromoterGroup.ID, actor.UserID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: only members of group %s can promote to %s", ErrForbidden, st.PromoterGroup.Name, st.Name)
	}
	return nil
}

// Request asks for a build to enter a stage. The answer's status says what
// happened: promoted, pending (waiting for checks, soak time or approvals) or
// failed. created is false when an earlier request (the same idempotency
// key, or a pending promotion of the build to the stage) is returned.
func (e *Engine) Request(ctx context.Context, tenantID uuid.UUID, actor Actor, buildID uuid.UUID, in RequestInput) (*Promotion, bool, error) {
	return e.request(ctx, tenantID, actor, buildID, in, KindPromote)
}

func (e *Engine) request(ctx context.Context, tenantID uuid.UUID, actor Actor, buildID uuid.UUID, in RequestInput, kind string) (*Promotion, bool, error) {
	in, err := in.Validate()
	if err != nil {
		return nil, false, err
	}
	if in.Override {
		if !actor.Admin {
			return nil, false, fmt.Errorf("%w: only administrators can override a stage's checks", ErrForbidden)
		}
		kind = KindOverride
	}
	var pid uuid.UUID
	var created bool
	var status string
	err = e.Store.inTx(ctx, func(tx *sql.Tx) error {
		if in.IdempotencyKey != "" {
			err := tx.QueryRowContext(ctx, `SELECT promotion_id FROM promotions WHERE tenant_id = $1 AND idempotency_key = $2`,
				tenantID, in.IdempotencyKey).Scan(&pid)
			if err == nil {
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		b, err := loadBuild(ctx, tx, tenantID, buildID, true)
		if err != nil {
			return err
		}
		l, st, err := e.stageOf(ctx, tx, tenantID, b, in.Stage)
		if err != nil {
			return err
		}
		if err := mayPromote(ctx, tx, actor, st); err != nil {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT promotion_id FROM promotions WHERE build_id = $1 AND stage_id = $2 AND status = 'pending'`,
			b.ID, st.ID).Scan(&pid)
		if err == nil {
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		cur, _, err := currentBuild(ctx, tx, tenantID, st.ID)
		if err != nil {
			return err
		}
		if cur == b.ID {
			return fmt.Errorf("%w: %s #%s is already the current build of %s", ErrConflict, b.Name, b.Number, st.Name)
		}
		// Making an earlier build current again is a rollback, with its own
		// permission and reason. A withdrawn build is no longer in the stage.
		reached, err := reachedStages(ctx, tx, b.ID)
		if err != nil {
			return err
		}
		if _, in := reached[st.ID]; in {
			return fmt.Errorf("%w: %s #%s is already in %s; roll %s back to make it the current build again",
				ErrConflict, b.Name, b.Number, st.Name, st.Name)
		}
		checks, err := e.evaluate(ctx, tx, tenantID, b, l, st, kind == KindOverride, nil, true)
		if err != nil {
			return err
		}
		var waiting []string
		status, waiting = Outcome(checks)
		raw, _ := json.Marshal(checks)
		var key any
		if in.IdempotencyKey != "" {
			key = in.IdempotencyKey
		}
		err = tx.QueryRowContext(ctx, `
			INSERT INTO promotions (tenant_id, build_id, lifecycle_id, stage_id, kind, status, waiting_for, checks, reason,
				requested_by, idempotency_key, decided_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CASE WHEN $6::varchar = 'pending' THEN NULL ELSE now() END)
			RETURNING promotion_id`,
			tenantID, b.ID, l.ID, st.ID, kind, status, pq.Array(waitingOrEmpty(waiting)), raw, in.Reason,
			nullUUID(actor.UserID), key).Scan(&pid)
		if pqCode(err) == "23505" {
			return fmt.Errorf("%w: a promotion of this build to %s is already pending", ErrConflict, st.Name)
		}
		if err != nil {
			return err
		}
		created = true
		if status == StatusPromoted {
			return enter(ctx, tx, tenantID, b.ID, st.ID, pid)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	p, err := e.Store.Promotion(ctx, tenantID, pid)
	if err != nil {
		return nil, false, err
	}
	if created {
		e.afterChange(ctx, tenantID, p)
	}
	return p, created, nil
}

func waitingOrEmpty(w []string) []string {
	if w == nil {
		return []string{}
	}
	return w
}

// enter puts the build in the stage. From then on the database refuses to
// replace the content of its artifacts. The lock settles a race with an upload:
// one that finished since the checks is seen here, a later one waits for this
// transaction and is refused.
func enter(ctx context.Context, tx *sql.Tx, tenantID, buildID, stageID, promotionID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO build_stages (build_id, stage_id, tenant_id, promotion_id) VALUES ($1, $2, $3, $4)
		ON CONFLICT (build_id, stage_id) DO NOTHING`, buildID, stageID, tenantID, promotionID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT 1 FROM artifacts WHERE artifact_id IN (SELECT artifact_id FROM build_artifacts WHERE build_id = $1)
		ORDER BY artifact_id FOR SHARE`, buildID); err != nil {
		return err
	}
	var replaced bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
			WHERE ba.build_id = $1 AND ba.checksum IS DISTINCT FROM a.checksum)`, buildID).Scan(&replaced); err != nil {
		return err
	}
	if replaced {
		return fmt.Errorf("%w: an artifact of the build was replaced during the promotion", ErrConflict)
	}
	return nil
}

func (e *Engine) afterChange(ctx context.Context, tenantID uuid.UUID, p *Promotion) {
	switch {
	case p.Status == StatusPromoted:
		e.Kick() // later stages may promote automatically
	case p.Status == StatusPending && contains(p.WaitingFor, "approvals") && len(p.Approvals) == 0 && e.OnPending != nil:
		e.OnPending(ctx, tenantID, p)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// reevaluate runs the gate of a pending promotion again and stores the
// outcome. A pending automatic promotion gives way when a newer build has
// become the stage's current build meanwhile.
func (e *Engine) reevaluate(ctx context.Context, tx *sql.Tx, tenantID, pid uuid.UUID) (string, error) {
	var buildID, stageID uuid.UUID
	var kind, status string
	err := tx.QueryRowContext(ctx, `SELECT build_id, stage_id, kind, status FROM promotions
		WHERE tenant_id = $1 AND promotion_id = $2 FOR UPDATE`, tenantID, pid).Scan(&buildID, &stageID, &kind, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: promotion not found", ErrNotFound)
	}
	if err != nil || status != StatusPending {
		return status, err
	}
	b, err := loadBuild(ctx, tx, tenantID, buildID, false)
	if err != nil {
		return "", err
	}
	l, err := e.Store.get(ctx, tx, tenantID, b.lifecycleIDOr(uuid.Nil).String())
	if err != nil {
		return "", err
	}
	var st *Stage
	for i := range l.Stages {
		if l.Stages[i].ID == stageID {
			st = &l.Stages[i]
		}
	}
	if st == nil {
		return "", fmt.Errorf("%w: stage not found", ErrNotFound)
	}
	approvals, err := loadApprovals(ctx, tx, []uuid.UUID{pid})
	if err != nil {
		return "", err
	}
	checks, err := e.evaluate(ctx, tx, tenantID, b, l, st, kind == KindOverride, approvals[pid], true)
	if err != nil {
		return "", err
	}
	newStatus, waiting := Outcome(checks)
	if kind == KindAuto && newStatus == StatusPromoted {
		if cur, started, err := currentBuild(ctx, tx, tenantID, st.ID); err != nil {
			return "", err
		} else if cur != uuid.Nil && started.After(b.StartedAt) {
			newStatus = StatusCancelled
			checks = append(checks, Check{Name: "superseded", Status: CheckFail, Detail: "a newer build is already in " + st.Name})
		}
	}
	raw, _ := json.Marshal(checks)
	_, err = tx.ExecContext(ctx, `UPDATE promotions SET status = $3, waiting_for = $4, checks = $5,
		decided_at = CASE WHEN $3::varchar = 'pending' THEN NULL ELSE now() END
		WHERE tenant_id = $1 AND promotion_id = $2`, tenantID, pid, newStatus, pq.Array(waitingOrEmpty(waiting)), raw)
	if err != nil {
		return "", err
	}
	if newStatus == StatusPromoted {
		return newStatus, enter(ctx, tx, tenantID, b.ID, st.ID, pid)
	}
	return newStatus, nil
}

func (b buildRow) lifecycleIDOr(def uuid.UUID) uuid.UUID {
	if b.lifecycleID.Valid {
		return b.lifecycleID.UUID
	}
	return def
}

// Decide records an approver's decision on a pending promotion.
func (e *Engine) Decide(ctx context.Context, tenantID uuid.UUID, actor Actor, pid uuid.UUID, decision, comment string) (*Promotion, error) {
	decision = strings.ToLower(strings.TrimSpace(decision))
	comment = strings.TrimSpace(comment)
	if decision != "approve" && decision != "reject" {
		return nil, invalid("decision must be approve or reject")
	}
	if utf8.RuneCountInString(comment) > 2000 {
		return nil, invalid("comment is longer than 2000 characters")
	}
	if actor.UserID == uuid.Nil {
		return nil, fmt.Errorf("%w: sign in to approve", ErrForbidden)
	}
	err := e.Store.inTx(ctx, func(tx *sql.Tx) error {
		var buildID, stageID uuid.UUID
		var status string
		var requester uuid.NullUUID
		err := tx.QueryRowContext(ctx, `SELECT build_id, stage_id, status, requested_by FROM promotions
			WHERE tenant_id = $1 AND promotion_id = $2 FOR UPDATE`, tenantID, pid).Scan(&buildID, &stageID, &status, &requester)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: promotion not found", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if status != StatusPending {
			return fmt.Errorf("%w: the promotion is already %s", ErrConflict, status)
		}
		b, err := loadBuild(ctx, tx, tenantID, buildID, false)
		if err != nil {
			return err
		}
		l, err := e.Store.get(ctx, tx, tenantID, b.lifecycleIDOr(uuid.Nil).String())
		if err != nil {
			return err
		}
		var st *Stage
		for i := range l.Stages {
			if l.Stages[i].ID == stageID {
				st = &l.Stages[i]
			}
		}
		if st == nil || st.Approvals == 0 {
			return fmt.Errorf("%w: this stage needs no approvals", ErrConflict)
		}
		if err := mayApprove(ctx, tx, actor, st, b, requester); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO promotion_approvals (promotion_id, tenant_id, approver_id, decision, comment)
			VALUES ($1, $2, $3, $4, $5)`, pid, tenantID, actor.UserID, decision, comment)
		if pqCode(err) == "23505" {
			return fmt.Errorf("%w: you already decided on this promotion", ErrConflict)
		}
		if err != nil {
			return err
		}
		_, err = e.reevaluate(ctx, tx, tenantID, pid)
		return err
	})
	if err != nil {
		return nil, err
	}
	p, err := e.Store.Promotion(ctx, tenantID, pid)
	if err == nil && p.Status == StatusPromoted {
		e.Kick()
	}
	return p, err
}

// mayApprove: members of the stage's approver group (administrators when it
// has none), and, with separation of duties, nobody who asked for the
// promotion, reported the build or uploaded its artifacts.
func mayApprove(ctx context.Context, q querier, actor Actor, st *Stage, b buildRow, requester uuid.NullUUID) error {
	if st.ApproverGroup != nil {
		ok, err := inGroup(ctx, q, st.ApproverGroup.ID, actor.UserID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: only members of group %s approve promotions to %s", ErrForbidden, st.ApproverGroup.Name, st.Name)
		}
	} else if !actor.Admin {
		return fmt.Errorf("%w: only administrators approve promotions to %s (the lifecycle can name an approver group)", ErrForbidden, st.Name)
	}
	if !st.SeparateDuties {
		return nil
	}
	switch {
	case requester.Valid && requester.UUID == actor.UserID:
		return fmt.Errorf("%w: you asked for this promotion; someone else must approve it", ErrForbidden)
	case b.createdBy.Valid && b.createdBy.UUID == actor.UserID:
		return fmt.Errorf("%w: you reported this build; someone else must approve it", ErrForbidden)
	}
	var uploaded bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE ba.build_id = $1 AND a.uploaded_by = $2)`, b.ID, actor.UserID).Scan(&uploaded); err != nil {
		return err
	}
	if uploaded {
		return fmt.Errorf("%w: you uploaded artifacts of this build; someone else must approve it", ErrForbidden)
	}
	return nil
}

// Cancel withdraws a pending promotion (its requester or an administrator).
func (e *Engine) Cancel(ctx context.Context, tenantID uuid.UUID, actor Actor, pid uuid.UUID) (*Promotion, error) {
	err := e.Store.inTx(ctx, func(tx *sql.Tx) error {
		var status string
		var requester uuid.NullUUID
		err := tx.QueryRowContext(ctx, `SELECT status, requested_by FROM promotions WHERE tenant_id = $1 AND promotion_id = $2 FOR UPDATE`,
			tenantID, pid).Scan(&status, &requester)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: promotion not found", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if status != StatusPending {
			return fmt.Errorf("%w: the promotion is already %s", ErrConflict, status)
		}
		if !actor.Admin && !(requester.Valid && requester.UUID == actor.UserID) {
			return fmt.Errorf("%w: only who asked for the promotion, or an administrator, can cancel it", ErrForbidden)
		}
		_, err = tx.ExecContext(ctx, `UPDATE promotions SET status = 'cancelled', waiting_for = '{}', decided_at = now()
			WHERE tenant_id = $1 AND promotion_id = $2`, tenantID, pid)
		return err
	})
	if err != nil {
		return nil, err
	}
	return e.Store.Promotion(ctx, tenantID, pid)
}

// RollbackInput rolls a stage back.
type RollbackInput struct {
	// BuildID is the build to go back to; default: the stage's previous build.
	BuildID *uuid.UUID `json:"build_id"`
	Reason  string     `json:"reason"`
}

// Rollback makes an earlier build the current build of a stage again, at
// once and without its gate: that build passed this stage before. The
// build that was current is withdrawn from the stage and the stages after
// it, so stage views stop serving it and it cannot be promoted further
// without passing the gates again.
func (e *Engine) Rollback(ctx context.Context, tenantID uuid.UUID, actor Actor, lifecycle, stage string, in RollbackInput) (*Promotion, error) {
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || utf8.RuneCountInString(in.Reason) > 2000 {
		return nil, invalid("a rollback needs a reason (at most 2000 characters)")
	}
	var pid uuid.UUID
	err := e.Store.inTx(ctx, func(tx *sql.Tx) error {
		l, err := e.Store.get(ctx, tx, tenantID, lifecycle)
		if err != nil {
			return err
		}
		st, ok := l.StageNamed(strings.ToLower(strings.TrimSpace(stage)))
		if !ok {
			return fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
		}
		if !actor.Manager && !actor.Admin && (st.PromoterGroup == nil || mayPromote(ctx, tx, actor, st) != nil) {
			return fmt.Errorf("%w: rolling back %s takes an artifact admin or a member of its promoter group", ErrForbidden, st.Name)
		}
		// One rollback of a stage at a time.
		if _, err := tx.ExecContext(ctx, `SELECT 1 FROM lifecycle_stages WHERE stage_id = $1 FOR UPDATE`, st.ID); err != nil {
			return err
		}
		cur, _, err := currentBuild(ctx, tx, tenantID, st.ID)
		if err != nil {
			return err
		}
		if cur == uuid.Nil {
			return fmt.Errorf("%w: %s has no build to roll back", ErrConflict, st.Name)
		}
		var target uuid.UUID
		if in.BuildID != nil {
			target = *in.BuildID
			var ok bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM build_stages WHERE build_id = $1 AND stage_id = $2)`,
				target, st.ID).Scan(&ok); err != nil {
				return err
			}
			if !ok || target == cur {
				return invalid("roll back to a build that is in %s and is not its current build", st.Name)
			}
		} else {
			err := tx.QueryRowContext(ctx, `
				SELECT p.build_id FROM promotions p
				WHERE p.tenant_id = $1 AND p.stage_id = $2 AND p.status = 'promoted' AND p.build_id <> $3
					AND EXISTS (SELECT 1 FROM build_stages bs WHERE bs.build_id = p.build_id AND bs.stage_id = p.stage_id)
				ORDER BY p.decided_at DESC LIMIT 1`, tenantID, st.ID, cur).Scan(&target)
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: %s has no earlier build to roll back to", ErrConflict, st.Name)
			}
			if err != nil {
				return err
			}
		}
		withdrawn, err := loadBuild(ctx, tx, tenantID, cur, false)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for _, s := range l.Downstream(st.Name) {
			ids = append(ids, s.ID)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM build_stages WHERE build_id = $1 AND stage_id = ANY($2)`, cur, pq.Array(ids)); err != nil {
			return err
		}
		raw, _ := json.Marshal([]Check{{Name: "rollback", Status: CheckPass,
			Detail: fmt.Sprintf("replaces %s #%s, which is withdrawn from %s and later stages", withdrawn.Name, withdrawn.Number, st.Name)}})
		return tx.QueryRowContext(ctx, `
			INSERT INTO promotions (tenant_id, build_id, lifecycle_id, stage_id, kind, status, checks, reason, requested_by, decided_at)
			VALUES ($1, $2, $3, $4, 'rollback', 'promoted', $5, $6, $7, now()) RETURNING promotion_id`,
			tenantID, target, l.ID, st.ID, raw, in.Reason, nullUUID(actor.UserID)).Scan(&pid)
	})
	if err != nil {
		return nil, err
	}
	return e.Store.Promotion(ctx, tenantID, pid)
}

// ---- background ------------------------------------------------------------

// Run completes pending promotions and promotes automatically, every
// interval and whenever Kick is called, until ctx ends.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := e.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("promotion tick failed", "component", "promotion", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kick:
		}
	}
}

// Tick looks at every tenant's pending promotions and automatic stages once.
func (e *Engine) Tick(ctx context.Context) error {
	sys := database.WithSystemScope(ctx)
	type pending struct {
		id, tenant uuid.UUID
		created    time.Time
		soak       int
	}
	rows, err := e.Store.DB.QueryContext(sys, `SELECT p.promotion_id, p.tenant_id, p.created_at, s.min_soak_seconds
		FROM promotions p JOIN lifecycle_stages s ON s.stage_id = p.stage_id
		WHERE p.status = 'pending' ORDER BY p.created_at LIMIT 500`)
	if err != nil {
		return err
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.tenant, &p.created, &p.soak); err != nil {
			rows.Close()
			return err
		}
		list = append(list, p)
	}
	rows.Close()
	for _, p := range list {
		if ctx.Err() != nil {
			return nil
		}
		tctx := database.WithTenantScope(ctx, p.tenant)
		err := e.Store.inTx(tctx, func(tx *sql.Tx) error {
			// The soak time does not count: it can be longer than the expiry.
			if e.now().Sub(p.created) > PendingExpiry+time.Duration(p.soak)*time.Second {
				_, err := tx.ExecContext(tctx, `UPDATE promotions SET status = 'cancelled', waiting_for = '{}', decided_at = now(),
					checks = checks || '[{"name":"expired","status":"fail","detail":"still pending 14 days after its soak time"}]'::jsonb
					WHERE tenant_id = $1 AND promotion_id = $2 AND status = 'pending'`, p.tenant, p.id)
				return err
			}
			_, err := e.reevaluate(tctx, tx, p.tenant, p.id)
			return err
		})
		if err != nil {
			slog.Warn("pending promotion not re-evaluated", "component", "promotion", "promotion_id", p.id, "error", err)
		}
	}

	type auto struct{ stage, tenant, lifecycle uuid.UUID }
	rows, err = e.Store.DB.QueryContext(sys, `SELECT stage_id, tenant_id, lifecycle_id FROM lifecycle_stages WHERE auto_promote`)
	if err != nil {
		return err
	}
	var autos []auto
	for rows.Next() {
		var a auto
		if err := rows.Scan(&a.stage, &a.tenant, &a.lifecycle); err != nil {
			rows.Close()
			return err
		}
		autos = append(autos, a)
	}
	rows.Close()
	for _, a := range autos {
		if ctx.Err() != nil {
			return nil
		}
		if err := e.autoPromote(database.WithTenantScope(ctx, a.tenant), a.tenant, a.lifecycle, a.stage); err != nil {
			slog.Warn("automatic promotion failed", "component", "promotion", "stage_id", a.stage, "error", err)
		}
	}
	return nil
}

// maxAutoTries bounds the builds autoPromote tries per stage in one tick; the
// next tick goes on from there.
const maxAutoTries = 10

// autoPromote moves the newest passed build whose gate passes into the stage.
// Each build is tried once: when one is refused, the next newest is tried. A
// newer build that is still pending goes first. Only builds newer than every
// build the stage has had count, so a rollback never brings in a build that
// was passed over before it.
func (e *Engine) autoPromote(ctx context.Context, tenantID, lifecycleID, stageID uuid.UUID) error {
	l, err := e.Store.Get(ctx, tenantID, lifecycleID.String())
	if err != nil {
		return err
	}
	var st *Stage
	for i := range l.Stages {
		if l.Stages[i].ID == stageID {
			st = &l.Stages[i]
		}
	}
	if st == nil || !st.AutoPromote {
		return nil
	}
	var upstream []uuid.UUID
	for _, u := range st.Upstream {
		if s, ok := l.StageNamed(u); ok {
			upstream = append(upstream, s.ID)
		}
	}
	need := len(upstream)
	if st.UpstreamMode == "any" && need > 0 {
		need = 1
	}
	for try := 0; try < maxAutoTries; try++ {
		var cand uuid.UUID
		var pending bool
		err := e.Store.DB.QueryRowContext(ctx, `
			SELECT b.build_id, COALESCE(p.pending, false) FROM builds b
			LEFT JOIN LATERAL (SELECT bool_or(status = 'pending') AS pending FROM promotions
				WHERE tenant_id = $1 AND build_id = b.build_id AND stage_id = $5) p ON true
			WHERE b.tenant_id = $1 AND b.lifecycle_id = $2 AND b.status = 'passed'
				AND GREATEST(b.started_at, (SELECT MAX(entered_at) FROM build_stages WHERE build_id = b.build_id)) > now() - interval '30 days'
				AND (SELECT COUNT(*) FROM build_stages bs WHERE bs.build_id = b.build_id AND bs.stage_id = ANY($3)) >= $4
				AND COALESCE(p.pending, true)
				AND NOT EXISTS (SELECT 1 FROM promotions h JOIN builds hb ON hb.build_id = h.build_id
					WHERE h.tenant_id = $1 AND h.stage_id = $5 AND h.status = 'promoted' AND hb.started_at >= b.started_at)
			ORDER BY b.started_at DESC LIMIT 1`, tenantID, lifecycleID, pq.Array(upstream), need, st.ID).Scan(&cand, &pending)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && pending) {
			return nil
		}
		if err != nil {
			return err
		}
		p, _, err := e.request(ctx, tenantID, Actor{}, cand, RequestInput{Stage: st.Name}, KindAuto)
		if errors.Is(err, ErrConflict) {
			return nil
		}
		if err != nil {
			return err
		}
		if p.Status != StatusFailed {
			return nil
		}
	}
	return nil
}
