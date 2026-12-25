package promotion

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

// A stage can hand its current build on: into a release of the project's product, and
// into a device update channel. The promotion (or rollback) records in its own
// transaction that there is something to do; the work follows right after. It brings
// the product and the channel in line with the stage, whatever happened before, so
// doing it twice does no harm.

// Kinds of publication.
const (
	PublishProduct = "product"
	PublishRollout = "rollout"
)

// Publication statuses.
const (
	PublicationPending = "pending"
	PublicationDone    = "done"
	PublicationSkipped = "skipped" // there is nothing to hand on
	PublicationFailed  = "failed"  // refused; tried again, because a signature or an SBOM can still arrive
)

const (
	publishBatch    = 100
	publishTries    = 80 // about three days
	publishMaxDelay = time.Hour
)

// PublishError is an outcome people are told: Skip when there is nothing to hand on,
// otherwise a refusal. Any other error is a fault, and is only logged.
type PublishError struct {
	Skip   bool
	Reason string
}

func (e *PublishError) Error() string { return e.Reason }

// StageContent is what a stage holds of a project, for a product or a channel.
type StageContent struct {
	Project   string
	StageID   uuid.UUID
	Build     *BuildRef // nil: the project has no build left in the stage
	Promotion uuid.UUID // the promotion that made Build current
	Artifacts []uuid.UUID
	// Withdrawn are the promotions of builds a rollback took out of the stage.
	Withdrawn []uuid.UUID
	// Channel is empty when the stage feeds no channel any more.
	Channel         string
	StartPercentage int
}

// Publisher brings a product or a device update channel in line with a stage.
type Publisher func(ctx context.Context, tenantID uuid.UUID, in StageContent) (detail string, err error)

// schedulePublication records that the stages' content of a project changed. The
// caller has worked out the current builds, in the same transaction.
func schedulePublication(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, name string, stages ...uuid.UUID) error {
	// A stage that no longer feeds a channel still has to stop what it started.
	_, err := tx.ExecContext(ctx, `
		INSERT INTO stage_publications (stage_id, build_name, kind, tenant_id)
		SELECT s.stage_id, $2, k.kind, $1 FROM lifecycle_stages s
		CROSS JOIN LATERAL (VALUES ('product', s.product_release), ('rollout', s.ota_channel <> '' OR EXISTS (
			SELECT 1 FROM stage_publications o WHERE o.stage_id = s.stage_id AND o.build_name = $2 AND o.kind = 'rollout'))) k(kind, wanted)
		WHERE s.tenant_id = $1 AND s.stage_id = ANY($3) AND k.wanted
		ON CONFLICT (stage_id, build_name, kind) DO UPDATE SET status = 'pending', detail = '', attempts = 0,
			next_try_at = clock_timestamp(), updated_at = clock_timestamp()`, tenantID, name, pq.Array(stages))
	return err
}

// RunPublications hands builds on, every interval and right after a promotion or
// rollback, until ctx ends.
func (e *Engine) RunPublications(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := e.Publish(ctx); err != nil && ctx.Err() == nil {
			slog.Error("product releases and rollouts not updated", "component", "promotion", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.kickPublish:
		}
	}
}

type publicationKey struct {
	tenant, stage uuid.UUID
	name, kind    string
}

// Publish does what is due.
func (e *Engine) Publish(ctx context.Context) error {
	rows, err := e.Store.DB.QueryContext(database.WithSystemScope(ctx), `
		SELECT tenant_id, stage_id, build_name, kind FROM stage_publications
		WHERE status IN ('pending', 'failed') AND next_try_at <= clock_timestamp() AND attempts < $1
		ORDER BY row_number() OVER (PARTITION BY tenant_id ORDER BY next_try_at), next_try_at LIMIT $2`, publishTries, publishBatch)
	if err != nil {
		return err
	}
	var due []publicationKey
	for rows.Next() {
		var k publicationKey
		if err := rows.Scan(&k.tenant, &k.stage, &k.name, &k.kind); err != nil {
			rows.Close()
			return err
		}
		due = append(due, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, k := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := e.publishOne(database.WithTenantScope(ctx, k.tenant), k); err != nil && ctx.Err() == nil {
			slog.Warn("build not handed on", "component", "promotion", "stage_id", k.stage, "project", k.name, "kind", k.kind, "error", err)
		}
	}
	return ctx.Err()
}

// publishOne holds the row's lock while it works: a promotion that commits meanwhile
// waits, and then asks for the work to be done again.
func (e *Engine) publishOne(ctx context.Context, k publicationKey) error {
	return e.inTx(ctx, func(tx *sql.Tx) error {
		var attempts int
		err := tx.QueryRowContext(ctx, `SELECT attempts FROM stage_publications
			WHERE tenant_id = $1 AND stage_id = $2 AND build_name = $3 AND kind = $4
				AND status IN ('pending', 'failed') AND next_try_at <= clock_timestamp()
			FOR UPDATE SKIP LOCKED`, k.tenant, k.stage, k.name, k.kind).Scan(&attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // another server has it
		}
		if err != nil {
			return err
		}
		status, detail := PublicationDone, ""
		in, fault := stageContent(ctx, tx, k)
		if fault == nil {
			do := e.Products
			if k.kind == PublishRollout {
				do = e.Rollouts
			}
			if do == nil {
				return nil
			}
			detail, fault = do(ctx, k.tenant, in)
		}
		var told *PublishError
		switch {
		case errors.As(fault, &told) && told.Skip:
			status, detail, fault = PublicationSkipped, told.Reason, nil
		case errors.As(fault, &told):
			status, detail, fault = PublicationFailed, told.Reason, nil
		case fault != nil:
			status, detail = PublicationPending, "This did not work. It is tried again."
		}
		if len(detail) > 2000 {
			detail = strings.ToValidUTF8(detail[:2000], "")
		}
		delay := publishMaxDelay
		if attempts < 7 {
			delay = min(delay, 30*time.Second<<attempts)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE stage_publications SET status = $5, detail = $6, attempts = attempts + 1,
				next_try_at = clock_timestamp() + $7 * interval '1 second', updated_at = clock_timestamp()
			WHERE tenant_id = $1 AND stage_id = $2 AND build_name = $3 AND kind = $4`,
			k.tenant, k.stage, k.name, k.kind, status, detail, delay.Seconds()); err != nil {
			return err
		}
		if fault != nil {
			slog.Warn("build not handed on; trying again", "component", "promotion", "stage_id", k.stage, "project", k.name, "kind", k.kind, "error", fault)
		}
		return nil
	})
}

func stageContent(ctx context.Context, q querier, k publicationKey) (StageContent, error) {
	in := StageContent{Project: k.name, StageID: k.stage}
	if err := q.QueryRowContext(ctx, `SELECT ota_channel, ota_start_percentage FROM lifecycle_stages WHERE tenant_id = $1 AND stage_id = $2`,
		k.tenant, k.stage).Scan(&in.Channel, &in.StartPercentage); err != nil {
		return in, err
	}
	if err := q.QueryRowContext(ctx, `
		SELECT COALESCE(array_agg(p.promotion_id), '{}') FROM promotions p JOIN builds b ON b.build_id = p.build_id
		WHERE p.tenant_id = $1 AND p.stage_id = $2 AND b.name = $3 AND p.status = 'promoted'
			AND NOT EXISTS (SELECT 1 FROM build_stages bs WHERE bs.build_id = p.build_id AND bs.stage_id = p.stage_id)`,
		k.tenant, k.stage, k.name).Scan(pq.Array(&in.Withdrawn)); err != nil {
		return in, err
	}
	var b BuildRef
	err := q.QueryRowContext(ctx, `
		SELECT b.build_id, b.name, b.number, COALESCE(b.version, ''), c.promotion_id,
			ARRAY(SELECT ba.artifact_id FROM build_artifacts ba JOIN artifacts a ON a.artifact_id = ba.artifact_id
				WHERE ba.build_id = b.build_id ORDER BY a.name, a.artifact_id)
		FROM stage_current_builds c JOIN builds b ON b.build_id = c.build_id
		WHERE c.tenant_id = $1 AND c.stage_id = $2 AND c.build_name = $3`, k.tenant, k.stage, k.name).
		Scan(&b.ID, &b.Name, &b.Number, &b.Version, &in.Promotion, pq.Array(&in.Artifacts))
	if errors.Is(err, sql.ErrNoRows) {
		return in, nil
	}
	in.Build = &b
	return in, err
}

// RetryPublication does a project's publications in a stage again now.
func (e *Engine) RetryPublication(ctx context.Context, tenantID uuid.UUID, lifecycle, stage, project string) error {
	_, st, err := e.Store.stage(ctx, tenantID, lifecycle, stage)
	if err != nil {
		return err
	}
	res, err := e.Store.DB.ExecContext(ctx, `UPDATE stage_publications SET attempts = 0, next_try_at = clock_timestamp()
		WHERE tenant_id = $1 AND stage_id = $2 AND build_name = $3 AND status IN ('pending', 'failed')`, tenantID, st.ID, project)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: nothing of %s is waiting to be tried again in %s", ErrConflict, project, st.Name)
	}
	e.kickPublications()
	return nil
}

func (s *Store) stage(ctx context.Context, tenantID uuid.UUID, lifecycle, stage string) (*Lifecycle, *Stage, error) {
	l, err := s.Get(ctx, tenantID, lifecycle)
	if err != nil {
		return nil, nil, err
	}
	st, ok := l.StageNamed(strings.ToLower(strings.TrimSpace(stage)))
	if !ok {
		return nil, nil, fmt.Errorf("%w: lifecycle %s has no stage %q", ErrNotFound, l.Name, stage)
	}
	return l, st, nil
}

// ---- what became of a build ------------------------------------------------

// ProductRef is a product release made from a build.
type ProductRef struct {
	ProductID uuid.UUID `json:"product_id"`
	Product   string    `json:"product"`
	ReleaseID uuid.UUID `json:"release_id"`
	Version   string    `json:"version"`
	Status    string    `json:"status"`
}

// Rollout is a device update made from a build, with what the devices reported.
type Rollout struct {
	ReleaseID  uuid.UUID `json:"release_id"`
	Stage      string    `json:"stage"`
	Artifact   string    `json:"artifact"`
	Version    string    `json:"version"`
	Channel    string    `json:"channel"`
	HWTarget   string    `json:"hw_target,omitempty"`
	Status     string    `json:"status"`
	Percentage int       `json:"percentage"`
	Offered    int       `json:"offered"`
	Downloaded int       `json:"downloaded"`
	Installed  int       `json:"installed"`
	Failed     int       `json:"failed"` // failed, or went back to the old version
	stageID    uuid.UUID
}

// Publication is what a stage hands on of a project's current build, and how it went.
type Publication struct {
	Project   string       `json:"project"`
	Kind      string       `json:"kind"`
	Status    string       `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	UpdatedAt time.Time    `json:"updated_at"`
	Products  []ProductRef `json:"products,omitempty"`
	Rollouts  []Rollout    `json:"rollouts,omitempty"`
}

// BuildReleases is where a build went after its stages.
type BuildReleases struct {
	Products []ProductRef `json:"products"`
	Rollouts []Rollout    `json:"rollouts"`
}

// Releases returns the product releases and device updates made from builds. Files in
// the hidden repositories are left out.
func (s *Store) Releases(ctx context.Context, tenantID uuid.UUID, builds []uuid.UUID, hidden map[uuid.UUID]bool) (map[uuid.UUID]*BuildReleases, error) {
	out := map[uuid.UUID]*BuildReleases{}
	for _, b := range builds {
		out[b] = &BuildReleases{Products: []ProductRef{}, Rollouts: []Rollout{}}
	}
	if len(builds) == 0 {
		return out, nil
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT rb.build_id, pr.product_id, pr.name, r.release_id, r.version, r.status
		FROM product_release_builds rb JOIN product_releases r ON r.release_id = rb.release_id
		JOIN products pr ON pr.product_id = r.product_id
		WHERE rb.tenant_id = $1 AND rb.build_id = ANY($2) ORDER BY pr.name, r.version`, tenantID, pq.Array(builds))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var b uuid.UUID
		var p ProductRef
		if err := rows.Scan(&b, &p.ProductID, &p.Product, &p.ReleaseID, &p.Version, &p.Status); err != nil {
			rows.Close()
			return nil, err
		}
		out[b].Products = append(out[b].Products, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = s.DB.QueryContext(ctx, `
		SELECT p.build_id, o.release_id, st.stage_id, st.name, a.name, o.version, o.channel, COALESCE(o.hw_target, ''), o.status, o.rollout_pct,
			COUNT(d.id) FILTER (WHERE d.status = 'offered'), COUNT(d.id) FILTER (WHERE d.status = 'downloaded'),
			COUNT(d.id) FILTER (WHERE d.status = 'installed'), COUNT(d.id) FILTER (WHERE d.status IN ('failed', 'rolled_back'))
		FROM ota_releases o JOIN promotions p ON p.promotion_id = o.promotion_id
		JOIN lifecycle_stages st ON st.stage_id = p.stage_id
		JOIN artifacts a ON a.artifact_id = o.artifact_id
		LEFT JOIN ota_device_reports d ON d.release_id = o.release_id
		WHERE o.tenant_id = $1 AND p.build_id = ANY($2) AND NOT (o.repository_id = ANY($3))
		GROUP BY p.build_id, o.release_id, st.stage_id, st.name, st.position, a.name
		ORDER BY st.position, a.name, o.created_at DESC`, tenantID, pq.Array(builds), pq.Array(slices.AppendSeq([]uuid.UUID{}, maps.Keys(hidden))))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b uuid.UUID
		var r Rollout
		if err := rows.Scan(&b, &r.ReleaseID, &r.stageID, &r.Stage, &r.Artifact, &r.Version, &r.Channel, &r.HWTarget, &r.Status, &r.Percentage,
			&r.Offered, &r.Downloaded, &r.Installed, &r.Failed); err != nil {
			return nil, err
		}
		out[b].Rollouts = append(out[b].Rollouts, r)
	}
	return out, rows.Err()
}

// Publications lists what a stage hands on, by project.
func (s *Store) Publications(ctx context.Context, tenantID uuid.UUID, lifecycle, stage string, hidden map[uuid.UUID]bool) ([]Publication, error) {
	_, st, err := s.stage(ctx, tenantID, lifecycle, stage)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT p.build_name, p.kind, p.status, p.detail, p.updated_at, c.build_id
		FROM stage_publications p LEFT JOIN stage_current_builds c ON c.stage_id = p.stage_id AND c.build_name = p.build_name
		WHERE p.tenant_id = $1 AND p.stage_id = $2
		ORDER BY (p.status = 'failed') DESC, p.updated_at DESC, p.build_name, p.kind LIMIT 1000`, tenantID, st.ID)
	if err != nil {
		return nil, err
	}
	out := []Publication{}
	var builds []uuid.UUID
	var of []uuid.NullUUID
	for rows.Next() {
		var p Publication
		var b uuid.NullUUID
		if err := rows.Scan(&p.Project, &p.Kind, &p.Status, &p.Detail, &p.UpdatedAt, &b); err != nil {
			rows.Close()
			return nil, err
		}
		out, of = append(out, p), append(of, b)
		if b.Valid {
			builds = append(builds, b.UUID)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	releases, err := s.Releases(ctx, tenantID, builds, hidden)
	if err != nil {
		return nil, err
	}
	for i := range out {
		rel := releases[of[i].UUID]
		if rel == nil {
			continue
		}
		if out[i].Kind == PublishProduct {
			out[i].Products = rel.Products
			continue
		}
		seen := map[string]bool{} // a file released again after a rollback has two
		for _, r := range rel.Rollouts {
			if key := r.Artifact + "\x00" + r.HWTarget; r.stageID == st.ID && !seen[key] {
				seen[key] = true
				out[i].Rollouts = append(out[i].Rollouts, r)
			}
		}
	}
	return out, nil
}

// rolloutCheck is the gate's look at the devices that already have the build: its
// rollout in the stages before must have started and not be stopped.
func (e *Engine) rolloutCheck(ctx context.Context, q querier, b buildRow, l *Lifecycle, st *Stage, reached map[uuid.UUID]time.Time, add func(string, string, string)) error {
	for _, up := range l.Stages {
		if _, in := reached[up.ID]; !in || up.OTAChannel == "" || !contains(st.Upstream, up.Name) {
			continue
		}
		var n, draft, paused, stopped, installed, failed int
		if err := q.QueryRowContext(ctx, `
			WITH mine AS (SELECT DISTINCT ON (o.artifact_id) o.release_id, o.status FROM ota_releases o
				JOIN promotions p ON p.promotion_id = o.promotion_id
				WHERE p.build_id = $1 AND p.stage_id = $2 ORDER BY o.artifact_id, o.created_at DESC),
			devices AS (SELECT COUNT(*) FILTER (WHERE d.status = 'installed') AS ok, COUNT(*) FILTER (WHERE d.status IN ('failed', 'rolled_back')) AS bad
				FROM mine JOIN ota_device_reports d ON d.release_id = mine.release_id)
			SELECT COUNT(*), COUNT(*) FILTER (WHERE status = 'draft'), COUNT(*) FILTER (WHERE status = 'paused'),
				COUNT(*) FILTER (WHERE status = 'rolled_back'), (SELECT ok FROM devices), (SELECT bad FROM devices) FROM mine`, b.ID, up.ID).
			Scan(&n, &draft, &paused, &stopped, &installed, &failed); err != nil {
			return err
		}
		name := "rollout: " + up.Name
		devices := fmt.Sprintf("%d devices installed it, %d failed", installed, failed)
		switch {
		case n == 0:
			var status, detail string
			err := q.QueryRowContext(ctx, `SELECT p.status, p.detail FROM stage_publications p
				JOIN stage_current_builds c ON c.stage_id = p.stage_id AND c.build_name = p.build_name
				WHERE p.stage_id = $1 AND p.build_name = $2 AND p.kind = 'rollout' AND c.build_id = $3`, up.ID, b.Name, b.ID).Scan(&status, &detail)
			switch {
			case errors.Is(err, sql.ErrNoRows), status == PublicationSkipped, status == PublicationDone:
				// no rollout was asked for, or the build has nothing for devices
			case err != nil:
				return err
			case status == PublicationFailed:
				add(name, CheckFail, "the device update could not be made: "+detail)
			default:
				add(name, CheckPending, "the device update is being made")
			}
		case stopped > 0:
			add(name, CheckFail, "the rollout was rolled back; "+devices)
		case paused > 0:
			add(name, CheckPending, "the rollout is paused; "+devices)
		case draft > 0:
			add(name, CheckPending, "the rollout has not started")
		default:
			add(name, CheckPass, devices)
		}
	}
	return nil
}
