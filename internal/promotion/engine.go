package promotion

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/promotion/proof"
)

// Evaluator runs the policy check on one artifact (the same check as
// GET /policy/check), with the stage's extra requirements.
type Evaluator func(ctx context.Context, tenantID, artifactID uuid.UUID, req pipelinegate.Requirements) (pipelinegate.Result, error)

// Engine decides promotions.
type Engine struct {
	Store    *Store
	Evaluate Evaluator
	// Gates are checks that features add to every stage (gate.go).
	Gates []Gate
	Now   func() time.Time
	// OnPending, if set, is told about promotions that wait for approvals.
	OnPending func(ctx context.Context, tenantID uuid.UUID, p *Promotion)
	// OnAtRisk, if set, is told about released builds that no longer pass their
	// stage's policy, together for each tenant.
	OnAtRisk func(ctx context.Context, tenantID uuid.UUID, list []AtRisk)
	// Signer signs the proof of each promotion; without one there are no proofs.
	Signer proof.Signer
	// EarlierKeys verify proofs from before the signing key changed.
	EarlierKeys []ed25519.PublicKey
	// Products and Rollouts hand a stage's builds on (publish.go).
	Products, Rollouts Publisher
	kick               chan struct{}
	kickPublish        chan struct{}
	slots              chan struct{}
}

// NewEngine creates an engine.
func NewEngine(store *Store, eval Evaluator) *Engine {
	return &Engine{Store: store, Evaluate: eval, Now: time.Now, kick: make(chan struct{}, 1), kickPublish: make(chan struct{}, 1),
		slots: make(chan struct{}, maxTransactions)}
}

// maxTransactions bounds the engine's open transactions. Each holds a database
// connection while it waits for its project's turn, and the policy checks inside
// need others: without a bound, a burst of requests could take the whole pool (25)
// and wait for itself.
const maxTransactions = 8

func (e *Engine) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	select {
	case e.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-e.slots }()
	return e.Store.inTx(ctx, fn)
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
	e.kickPublications()
}

func (e *Engine) kickPublications() {
	select {
	case e.kickPublish <- struct{}{}:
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

// lockProject makes the promotions and rollbacks of a project (a build name) take
// turns, until the transaction ends. Take it before locking one of its builds.
func lockProject(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, name string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('promotion:' || $1 || ':' || $2, 0))`,
		tenantID.String(), name)
	return err
}

// current is a project's place in a stage: its current build and the one
// before it, to which a rollback returns.
type current struct {
	build    uuid.UUID // uuid.Nil: the project has no build in the stage
	started  time.Time
	previous uuid.NullUUID
}

// currentBuild returns the current build of a project in a stage.
func currentBuild(ctx context.Context, q querier, tenantID, stageID uuid.UUID, name string) (current, error) {
	var c current
	err := q.QueryRowContext(ctx, `
		SELECT c.build_id, b.started_at, c.previous_build_id
		FROM stage_current_builds c JOIN builds b ON b.build_id = c.build_id
		WHERE c.tenant_id = $1 AND c.stage_id = $2 AND c.build_name = $3`, tenantID, stageID, name).
		Scan(&c.build, &c.started, &c.previous)
	if errors.Is(err, sql.ErrNoRows) {
		return current{}, nil
	}
	return c, err
}

// refreshCurrent works out a project's current build in the stages again: the
// build of the latest promotion that is still in the stage (a rollback withdraws
// a build), and the one before it. The caller holds the project's lock.
func refreshCurrent(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, name string, stages ...uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM stage_current_builds
		WHERE tenant_id = $1 AND build_name = $2 AND stage_id = ANY($3)`, tenantID, name, pq.Array(stages)); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO stage_current_builds (stage_id, build_name, tenant_id, build_id, previous_build_id, promotion_id, since)
		WITH ranked AS (
			SELECT p.stage_id, p.build_id, p.promotion_id, p.decided_at,
				row_number() OVER w AS n, first_value(p.build_id) OVER w AS current
			FROM builds b
			JOIN promotions p ON p.tenant_id = b.tenant_id AND p.build_id = b.build_id
			JOIN build_stages bs ON bs.build_id = p.build_id AND bs.stage_id = p.stage_id
			WHERE b.tenant_id = $1 AND b.name = $2 AND p.stage_id = ANY($3) AND p.status = 'promoted'
			WINDOW w AS (PARTITION BY p.stage_id ORDER BY p.decided_at DESC, p.created_at DESC)
		), previous AS (
			SELECT DISTINCT ON (stage_id) stage_id, build_id FROM ranked WHERE build_id <> current ORDER BY stage_id, n
		)
		SELECT r.stage_id, $2, $1, r.build_id, v.build_id, r.promotion_id, r.decided_at
		FROM ranked r LEFT JOIN previous v ON v.stage_id = r.stage_id
		WHERE r.n = 1`, tenantID, name, pq.Array(stages))
	return err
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

	if err := e.rolloutCheck(ctx, q, b, l, st, reached, add); err != nil {
		return nil, err
	}
	artifacts, err := e.artifactChecks(ctx, q, tenantID, b.ID, st, add)
	if err != nil {
		return nil, err
	}
	more, err := e.gateChecks(ctx, GateInput{TenantID: tenantID, Project: b.Name, Lifecycle: l.Name, Stage: st.Name, Artifacts: artifacts})
	if err != nil {
		return nil, err
	}
	for _, c := range more {
		checks = append(checks, c.Check)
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

// artifactChecks checks what the build contains. It returns the artifacts, or none
// if the build cannot pass because of what it contains.
func (e *Engine) artifactChecks(ctx context.Context, q querier, tenantID, buildID uuid.UUID, st *Stage, add func(string, string, string)) ([]uuid.UUID, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT a.artifact_id, a.name, COALESCE(a.version, ''), ba.checksum IS DISTINCT FROM a.checksum FROM build_artifacts ba
		JOIN artifacts a ON a.artifact_id = ba.artifact_id
		WHERE ba.build_id = $1 ORDER BY a.name, a.version LIMIT $2`, buildID, MaxArtifactChecks+1)
	if err != nil {
		return nil, err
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
			return nil, err
		}
		arts = append(arts, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	switch {
	case len(arts) == 0:
		add("artifacts", CheckFail, "no artifacts are linked to the build")
		return nil, nil
	case len(arts) > MaxArtifactChecks:
		add("artifacts", CheckFail, fmt.Sprintf("the build has more than %d artifacts", MaxArtifactChecks))
		return nil, nil
	}
	req, _ := pipelinegate.ParseRequirements(strings.Join(st.Requirements, ","))
	what := "scan and vulnerabilities"
	if len(st.Requirements) > 0 {
		what += ", " + strings.Join(st.Requirements, ", ")
	}
	replaced := false
	ids := make([]uuid.UUID, 0, len(arts))
	for _, a := range arts {
		ids = append(ids, a.id)
		if a.replaced {
			replaced = true
			add(contentCheck+a.name+" "+a.version, CheckFail,
				"other content was uploaded under this version after the build linked it; upload it as a new version in a new build")
		}
	}
	if replaced {
		return nil, nil
	}
	add("artifacts", CheckPass, fmt.Sprintf("%d artifact(s), checked for %s", len(arts), what))
	if e.Evaluate == nil {
		return ids, nil
	}
	for _, a := range arts {
		res, err := e.Evaluate(ctx, tenantID, a.id, req)
		if err != nil {
			return nil, fmt.Errorf("policy check of %s %s: %w", a.name, a.version, err)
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
	return ids, nil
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
	if st, err = st.forProject(ctx, e.Store.DB, tenantID, b.Name); err != nil {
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
	if actor.UserID == uuid.Nil || actor.Admin {
		return nil
	}
	if st.noPromoters {
		return fmt.Errorf("%w: only the project's team can promote to %s, and this project has no team with members", ErrForbidden, st.Name)
	}
	if st.PromoterGroup == nil {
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
	err = e.inTx(ctx, func(tx *sql.Tx) error {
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
		b, err := loadBuild(ctx, tx, tenantID, buildID, false)
		if err != nil {
			return err
		}
		if err := lockProject(ctx, tx, tenantID, b.Name); err != nil {
			return err
		}
		b, err = loadBuild(ctx, tx, tenantID, buildID, true)
		if err != nil {
			return err
		}
		l, st, err := e.stageOf(ctx, tx, tenantID, b, in.Stage)
		if err != nil {
			return err
		}
		if st, err = st.forProject(ctx, tx, tenantID, b.Name); err != nil {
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
		cur, err := currentBuild(ctx, tx, tenantID, st.ID, b.Name)
		if err != nil {
			return err
		}
		if cur.build == b.ID {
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
				requested_by, idempotency_key, decided_at, checked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, CASE WHEN $6::varchar = 'pending' THEN NULL ELSE clock_timestamp() END, clock_timestamp())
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
			return e.enter(ctx, tx, tenantID, b, st, pid)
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
func (e *Engine) enter(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, b buildRow, st *Stage, promotionID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO build_stages (build_id, stage_id, tenant_id, promotion_id) VALUES ($1, $2, $3, $4)
		ON CONFLICT (build_id, stage_id) DO NOTHING`, b.ID, st.ID, tenantID, promotionID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		SELECT 1 FROM artifacts WHERE artifact_id IN (SELECT artifact_id FROM build_artifacts WHERE build_id = $1)
		ORDER BY artifact_id FOR SHARE`, b.ID); err != nil {
		return err
	}
	var replaced bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
			WHERE ba.build_id = $1 AND ba.checksum IS DISTINCT FROM a.checksum)`, b.ID).Scan(&replaced); err != nil {
		return err
	}
	if replaced {
		return fmt.Errorf("%w: an artifact of the build was replaced during the promotion", ErrConflict)
	}
	if err := refreshCurrent(ctx, tx, tenantID, b.Name, st.ID); err != nil {
		return err
	}
	if err := schedulePublication(ctx, tx, tenantID, b.Name, st.ID); err != nil {
		return err
	}
	return e.prove(ctx, tx, tenantID, promotionID, st)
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
	if err := lockProject(ctx, tx, tenantID, b.Name); err != nil {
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
	if st, err = st.forProject(ctx, tx, tenantID, b.Name); err != nil {
		return "", err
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
		if cur, err := currentBuild(ctx, tx, tenantID, st.ID, b.Name); err != nil {
			return "", err
		} else if cur.build != uuid.Nil && cur.started.After(b.StartedAt) {
			newStatus = StatusCancelled
			checks = append(checks, Check{Name: "superseded", Status: CheckFail, Detail: "a newer build is already in " + st.Name})
		}
	}
	raw, _ := json.Marshal(checks)
	_, err = tx.ExecContext(ctx, `UPDATE promotions SET status = $3, waiting_for = $4, checks = $5,
		decided_at = CASE WHEN $3::varchar = 'pending' THEN NULL ELSE clock_timestamp() END, checked_at = clock_timestamp()
		WHERE tenant_id = $1 AND promotion_id = $2`, tenantID, pid, newStatus, pq.Array(waitingOrEmpty(waiting)), raw)
	if err != nil {
		return "", err
	}
	if newStatus == StatusPromoted {
		return newStatus, e.enter(ctx, tx, tenantID, b, st, pid)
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
	err := e.inTx(ctx, func(tx *sql.Tx) error {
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
		if st, err = st.forProject(ctx, tx, tenantID, b.Name); err != nil {
			return err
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
	err := e.inTx(ctx, func(tx *sql.Tx) error {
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
	// Build is the project (build name) to roll back. It may be left out when
	// only one project has a build in the stage, or when BuildID is given.
	Build string `json:"build"`
	// BuildID is the build to go back to; default: the project's previous build.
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
	err := e.inTx(ctx, func(tx *sql.Tx) error {
		l, err := e.Store.get(ctx, tx, tenantID, lifecycle)
		if err != nil {
			return err
		}
		st, ok := l.StageNamed(strings.ToLower(strings.TrimSpace(stage)))
		if !ok {
			return fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
		}
		name, err := rollbackProject(ctx, tx, tenantID, st, in)
		if err != nil {
			return err
		}
		if !actor.Manager && !actor.Admin {
			mine, err := st.forProject(ctx, tx, tenantID, name)
			if err != nil {
				return err
			}
			if mine.PromoterGroup == nil || mayPromote(ctx, tx, actor, mine) != nil {
				return fmt.Errorf("%w: rolling back %s takes an artifact admin or a member of its promoter group", ErrForbidden, st.Name)
			}
		}
		if err := lockProject(ctx, tx, tenantID, name); err != nil {
			return err
		}
		cur, err := currentBuild(ctx, tx, tenantID, st.ID, name)
		if err != nil {
			return err
		}
		if cur.build == uuid.Nil {
			return fmt.Errorf("%w: %s has no build of %s to roll back", ErrConflict, st.Name, name)
		}
		target := cur.previous.UUID
		if in.BuildID != nil {
			target = *in.BuildID
			var ok bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM build_stages WHERE build_id = $1 AND stage_id = $2)`,
				target, st.ID).Scan(&ok); err != nil {
				return err
			}
			if !ok || target == cur.build {
				return invalid("roll back to a build that is in %s and is not its current build", st.Name)
			}
		} else if !cur.previous.Valid {
			return fmt.Errorf("%w: %s has no earlier build of %s to roll back to", ErrConflict, st.Name, name)
		}
		withdrawn, err := loadBuild(ctx, tx, tenantID, cur.build, false)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for _, s := range l.Downstream(st.Name) {
			ids = append(ids, s.ID)
		}
		var left []uuid.UUID // the stages the build was in
		if err := tx.QueryRowContext(ctx, `WITH gone AS (DELETE FROM build_stages WHERE build_id = $1 AND stage_id = ANY($2) RETURNING stage_id)
			SELECT COALESCE(array_agg(stage_id), '{}') FROM gone`, cur.build, pq.Array(ids)).Scan(pq.Array(&left)); err != nil {
			return err
		}
		raw, _ := json.Marshal([]Check{{Name: "rollback", Status: CheckPass,
			Detail: fmt.Sprintf("replaces %s #%s, which is withdrawn from %s and later stages", withdrawn.Name, withdrawn.Number, st.Name)}})
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO promotions (tenant_id, build_id, lifecycle_id, stage_id, kind, status, checks, reason, requested_by, decided_at)
			VALUES ($1, $2, $3, $4, 'rollback', 'promoted', $5, $6, $7, clock_timestamp()) RETURNING promotion_id`,
			tenantID, target, l.ID, st.ID, raw, in.Reason, nullUUID(actor.UserID)).Scan(&pid); err != nil {
			return err
		}
		if err := refreshCurrent(ctx, tx, tenantID, name, ids...); err != nil {
			return err
		}
		if err := schedulePublication(ctx, tx, tenantID, name, left...); err != nil {
			return err
		}
		return e.prove(ctx, tx, tenantID, pid, st)
	})
	if err != nil {
		return nil, err
	}
	e.kickPublications() // a withdrawn build must not reach more devices
	return e.Store.Promotion(ctx, tenantID, pid)
}

// rollbackProject says which project a rollback is about. It never guesses: with
// several projects in the stage, the request has to name one.
func rollbackProject(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, st *Stage, in RollbackInput) (string, error) {
	name := strings.TrimSpace(in.Build)
	if in.BuildID != nil {
		b, err := loadBuild(ctx, tx, tenantID, *in.BuildID, false)
		if err != nil {
			return "", err
		}
		if name != "" && name != b.Name {
			return "", invalid("build_id is a build of %s, not of %s", b.Name, name)
		}
		return b.Name, nil
	}
	if name != "" {
		return name, nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(build_name), '') FROM stage_current_builds
		WHERE tenant_id = $1 AND stage_id = $2`, tenantID, st.ID).Scan(&n, &name); err != nil {
		return "", err
	}
	switch n {
	case 0:
		return "", fmt.Errorf("%w: %s has no build to roll back", ErrConflict, st.Name)
	case 1:
		return name, nil
	}
	return "", invalid("%d projects have a build in %s: say which one to roll back (build)", n, st.Name)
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
	if err := e.completePending(ctx); err != nil {
		return err
	}
	return e.promoteAutomatically(ctx)
}

const (
	// recheckApprovals: how often the gate of a promotion that only waits for
	// people runs again. An approval, or a change of the lifecycle, runs it at once.
	recheckApprovals = 10 * time.Minute
	// pendingWorkers evaluate pending promotions at the same time.
	pendingWorkers = 4
)

// completePending runs the gates of the pending promotions again. Every one that is
// due gets its turn: tenants alternate, so that a long queue of one tenant does not
// hold up the others.
func (e *Engine) completePending(ctx context.Context) error {
	type pending struct {
		id, tenant uuid.UUID
		expired    bool
	}
	rows, err := e.Store.DB.QueryContext(database.WithSystemScope(ctx), `
		WITH waiting AS (
			SELECT p.promotion_id, p.tenant_id, p.created_at, p.waiting_for, p.checked_at, l.updated_at,
				-- the soak time does not count: it can be longer than the expiry
				p.created_at + s.min_soak_seconds * interval '1 second' + $2 * interval '1 second' < $1 AS expired
			FROM promotions p
			JOIN lifecycle_stages s ON s.stage_id = p.stage_id
			JOIN lifecycles l ON l.lifecycle_id = p.lifecycle_id
			WHERE p.status = 'pending')
		SELECT promotion_id, tenant_id, expired FROM waiting
		WHERE expired OR waiting_for <> '{approvals}' OR checked_at IS NULL OR checked_at < updated_at
			OR checked_at < now() - $3 * interval '1 second'
		ORDER BY row_number() OVER (PARTITION BY tenant_id ORDER BY created_at), created_at`,
		e.now(), PendingExpiry.Seconds(), recheckApprovals.Seconds())
	if err != nil {
		return err
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.tenant, &p.expired); err != nil {
			rows.Close()
			return err
		}
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	work := make(chan pending)
	var wg sync.WaitGroup
	for i := 0; i < min(pendingWorkers, len(list)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if err := e.completeOne(database.WithTenantScope(ctx, p.tenant), p.tenant, p.id, p.expired); err != nil && ctx.Err() == nil {
					slog.Warn("pending promotion not re-evaluated", "component", "promotion", "promotion_id", p.id, "error", err)
				}
			}
		}()
	}
	for _, p := range list {
		if ctx.Err() != nil {
			break
		}
		work <- p
	}
	close(work)
	wg.Wait()
	return nil
}

func (e *Engine) completeOne(ctx context.Context, tenantID, pid uuid.UUID, expired bool) error {
	promoted := false
	err := e.inTx(ctx, func(tx *sql.Tx) error {
		if expired {
			_, err := tx.ExecContext(ctx, `UPDATE promotions SET status = 'cancelled', waiting_for = '{}', decided_at = clock_timestamp(),
				checks = checks || '[{"name":"expired","status":"fail","detail":"still pending 14 days after its soak time"}]'::jsonb
				WHERE tenant_id = $1 AND promotion_id = $2 AND status = 'pending'`, tenantID, pid)
			return err
		}
		status, err := e.reevaluate(ctx, tx, tenantID, pid)
		promoted = status == StatusPromoted
		return err
	})
	if err == nil && promoted {
		e.kickPublications()
	}
	return err
}

// autoStage is a stage that builds enter by themselves.
type autoStage struct {
	id, tenant, lifecycle uuid.UUID
	name                  string
	upstream              []uuid.UUID // the stages a build must be in first
	need                  int         // how many of them
	siblings              []uuid.UUID // every stage of the lifecycle
}

func (e *Engine) promoteAutomatically(ctx context.Context) error {
	rows, err := e.Store.DB.QueryContext(database.WithSystemScope(ctx), `
		SELECT s.stage_id, s.tenant_id, s.lifecycle_id, s.name,
			ARRAY(SELECT u.stage_id FROM lifecycle_stages u WHERE u.lifecycle_id = s.lifecycle_id AND u.name = ANY(s.upstream)),
			CASE WHEN s.upstream_mode = 'any' THEN LEAST(1, cardinality(s.upstream)) ELSE cardinality(s.upstream) END,
			ARRAY(SELECT a.stage_id FROM lifecycle_stages a WHERE a.lifecycle_id = s.lifecycle_id)
		FROM lifecycle_stages s WHERE s.auto_promote ORDER BY s.tenant_id, s.lifecycle_id, s.position`)
	if err != nil {
		return err
	}
	var autos []autoStage
	for rows.Next() {
		var a autoStage
		if err := rows.Scan(&a.id, &a.tenant, &a.lifecycle, &a.name, pq.Array(&a.upstream), &a.need, pq.Array(&a.siblings)); err != nil {
			rows.Close()
			return err
		}
		autos = append(autos, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, a := range autos {
		if ctx.Err() != nil {
			return nil
		}
		if err := e.autoPromote(database.WithTenantScope(ctx, a.tenant), a); err != nil {
			slog.Warn("automatic promotion failed", "component", "promotion", "stage_id", a.id, "error", err)
		}
	}
	return nil
}

// maxAutoTries bounds the builds of a project autoPromote tries per stage in one
// tick; the next tick goes on from there.
const maxAutoTries = 10

// autoPromote moves, for each project of the lifecycle, the newest passed build
// whose gate passes into the stage. Each build is tried once: when one is refused,
// the next newest is tried. A newer build that is still pending goes first. Only
// builds newer than every build of the project the stage has had count, so a
// rollback never brings in a build that was passed over before it.
func (e *Engine) autoPromote(ctx context.Context, a autoStage) error {
	var projects []string // nil: all of them
	for try := 0; try < maxAutoTries; try++ {
		candidates, err := e.autoCandidates(ctx, a, projects)
		if err != nil {
			return err
		}
		projects = []string{}
		for name, build := range candidates {
			if ctx.Err() != nil {
				return nil
			}
			p, _, err := e.request(ctx, a.tenant, Actor{}, build, RequestInput{Stage: a.name}, KindAuto)
			switch {
			case errors.Is(err, ErrConflict):
			case err != nil:
				// one project's trouble does not hold up the others
				slog.Warn("automatic promotion failed", "component", "promotion", "stage_id", a.id, "build_id", build, "error", err)
			case p.Status == StatusFailed:
				projects = append(projects, name)
			}
		}
		if len(projects) == 0 {
			return nil
		}
	}
	return nil
}

// autoCandidates returns, by project, the build to try next. Projects whose next
// build is already pending are left out.
func (e *Engine) autoCandidates(ctx context.Context, a autoStage, projects []string) (map[string]uuid.UUID, error) {
	rows, err := e.Store.DB.QueryContext(ctx, `
		WITH recent AS (
			SELECT b.build_id, b.name, b.started_at FROM builds b
			WHERE b.tenant_id = $1 AND b.lifecycle_id = $2 AND b.status = 'passed' AND b.started_at > now() - interval '30 days'
			UNION
			SELECT b.build_id, b.name, b.started_at FROM build_stages bs JOIN builds b ON b.build_id = bs.build_id
			WHERE bs.stage_id = ANY($6) AND bs.entered_at > now() - interval '30 days'
				AND b.tenant_id = $1 AND b.lifecycle_id = $2 AND b.status = 'passed'
		), newest AS (
			SELECT r.name, MAX(hb.started_at) AS started_at FROM (SELECT DISTINCT name FROM recent) r
			JOIN builds hb ON hb.tenant_id = $1 AND hb.name = r.name
			JOIN promotions h ON h.tenant_id = $1 AND h.build_id = hb.build_id AND h.stage_id = $5 AND h.status = 'promoted'
			GROUP BY r.name
		)
		SELECT DISTINCT ON (r.name) r.name, r.build_id, COALESCE(p.pending, false)
		FROM recent r
		LEFT JOIN newest n ON n.name = r.name
		LEFT JOIN LATERAL (SELECT bool_or(status = 'pending') AS pending FROM promotions
			WHERE tenant_id = $1 AND build_id = r.build_id AND stage_id = $5) p ON true
		WHERE (n.started_at IS NULL OR r.started_at > n.started_at)
			AND ($7::text[] IS NULL OR r.name = ANY($7))
			AND COALESCE(p.pending, true)
			AND (SELECT COUNT(*) FROM build_stages bs WHERE bs.build_id = r.build_id AND bs.stage_id = ANY($3)) >= $4
		ORDER BY r.name, r.started_at DESC`,
		a.tenant, a.lifecycle, pq.Array(a.upstream), a.need, a.id, pq.Array(a.siblings), pq.Array(projects))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]uuid.UUID{}
	for rows.Next() {
		var name string
		var build uuid.UUID
		var pending bool
		if err := rows.Scan(&name, &build, &pending); err != nil {
			return nil, err
		}
		if !pending {
			out[name] = build
		}
	}
	return out, rows.Err()
}
