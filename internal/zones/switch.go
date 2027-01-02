package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/replicate/receipt"
)

// Switch is what happens, or would happen, when a zone with copies becomes the
// zone of the repositories.
type Switch struct {
	From         string        `json:"from"`
	To           string        `json:"to"`
	Repositories int64         `json:"repositories"` // that get the other zone
	Files        int64         `json:"files"`
	WithoutCopy  int64         `json:"files_without_copy"` // they move only while their old zone works
	Examples     []MissingCopy `json:"examples"`           // of those
	NotAllowed   int64         `json:"not_allowed"`        // repositories whose organization may not use the zone: they stay
	Counting     bool          `json:"counting"`           // files from before zones are not listed yet
	Skipped      []string      `json:"skipped,omitempty"`  // after the switch: repositories that stay, and why
}

// MissingCopy is a file without a copy.
type MissingCopy struct {
	Repository string    `json:"repository"`
	File       string    `json:"file"`
	Size       int64     `json:"size"`
	StoredAt   time.Time `json:"stored_at"`
}

// PlanSwitch says what MakeMain would do.
func (m *Manager) PlanSwitch(ctx context.Context, from, to uuid.UUID) (*Switch, error) {
	ctx = database.WithSystemScope(ctx)
	if from == to {
		return nil, refuse("Choose another zone.")
	}
	a, err := loadZone(ctx, m.DB, from)
	if err != nil {
		return nil, err
	}
	b, err := loadZone(ctx, m.DB, to)
	if err != nil {
		return nil, err
	}
	var related bool
	if err := m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM storage_zone_targets WHERE zone_id = $1 AND target_id = $2)`, from, to).Scan(&related); err != nil {
		return nil, err
	}
	if !related {
		return nil, refuse("The zone %q has no copies in %q.", a.Name, b.Name)
	}
	s := &Switch{From: a.Name, To: b.Name, Examples: []MissingCopy{}}
	const repos = `FROM repositories r JOIN storage_zones z ON z.zone_id = $2 WHERE COALESCE(r.zone_id, '00000000-0000-0000-0000-000000000001') = $1`
	allowed := strings.ReplaceAll(allowedZone, "$1", "r.tenant_id")
	if err := m.DB.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE `+allowed+`), count(*) FILTER (WHERE NOT `+allowed+`), COALESCE(bool_or(r.unrecorded_files), false) `+repos, from, to).
		Scan(&s.Repositories, &s.NotAllowed, &s.Counting); err != nil {
		return nil, fmt.Errorf("count the repositories of the zone: %w", err)
	}
	const noCopy = `NOT EXISTS (SELECT 1 FROM blob_copies c WHERE c.tenant_id = l.tenant_id AND c.repository_id = l.repository_id AND c.storage_id = l.storage_id
		AND c.zone_id = $2 AND c.state = 'stored' AND c.generation = l.generation)`
	files := `FROM blob_locations l JOIN repositories r ON r.tenant_id = l.tenant_id AND r.repository_id = l.repository_id JOIN storage_zones z ON z.zone_id = $2
		WHERE l.zone_id = $1 AND l.storage_id NOT LIKE 'registry-uploads/%' AND COALESCE(r.zone_id, '00000000-0000-0000-0000-000000000001') = $1 AND ` + allowed
	if err := m.DB.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE `+noCopy+`) `+files, from, to).Scan(&s.Files, &s.WithoutCopy); err != nil {
		return nil, fmt.Errorf("count the files of the zone: %w", err)
	}
	if s.WithoutCopy == 0 {
		return s, nil
	}
	rows, err := m.DB.QueryContext(ctx, `SELECT r.name, l.storage_id, l.size, l.stored_at `+files+` AND `+noCopy+` ORDER BY l.stored_at DESC LIMIT 50`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c MissingCopy
		if err := rows.Scan(&c.Repository, &c.File, &c.Size, &c.StoredAt); err != nil {
			return nil, err
		}
		s.Examples = append(s.Examples, c)
	}
	return s, rows.Err()
}

// MakeMain gives the repositories of one zone another one, in which their
// copies are. New files go there at once. Files with a copy there do not need
// the old zone any more. copyBack makes the old zone a target of the new one.
func (m *Manager) MakeMain(ctx context.Context, from, to uuid.UUID, copyBack bool, by Actor) (*Switch, error) {
	s, err := m.PlanSwitch(ctx, from, to)
	if err != nil {
		return nil, err
	}
	ctx = database.WithSystemScope(ctx)
	a, err := loadZone(ctx, m.DB, from)
	if err != nil {
		return nil, err
	}
	if a.Confined && strings.TrimSpace(by.Reason) == "" {
		return nil, refuse("Give the reason why the files may leave the zone %q.", a.Name)
	}
	if copyBack {
		targets, err := m.ids(ctx, `SELECT target_id FROM storage_zone_targets WHERE zone_id = $1`, to)
		if err != nil {
			return nil, err
		}
		if _, err := m.SetTargets(ctx, to, append(targets, from), by.Name); err != nil {
			return nil, err
		}
	}
	rows, err := m.DB.QueryContext(ctx, `SELECT r.tenant_id, r.repository_id, r.name FROM repositories r JOIN storage_zones z ON z.zone_id = $2
		WHERE COALESCE(r.zone_id, $3) = $1 AND `+strings.ReplaceAll(allowedZone, "$1", "r.tenant_id")+` ORDER BY r.created_at`, from, to, DefaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type repo struct {
		tenant, id uuid.UUID
		name       string
	}
	var repos []repo
	for rows.Next() {
		var r repo
		if err := rows.Scan(&r.tenant, &r.id, &r.name); err != nil {
			return nil, err
		}
		repos = append(repos, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// New repositories first, so that none is created in the old zone meanwhile
	if _, err := m.DB.ExecContext(ctx, `UPDATE tenants t SET default_zone_id = NULLIF($2, $3::uuid) FROM storage_zones z
		WHERE z.zone_id = $2 AND COALESCE(t.default_zone_id, $3) = $1 AND `+strings.ReplaceAll(allowedZone, "$1", "t.tenant_id"), from, to, DefaultID); err != nil {
		return nil, fmt.Errorf("change the default storage zone: %w", err)
	}
	s.Repositories = 0
	by.Platform = true
	for _, r := range repos {
		_, _, err := m.MoveRepository(ctx, r.tenant, r.id, to, by)
		var no *Refused
		switch {
		case errors.As(err, &no):
			s.Skipped = append(s.Skipped, r.name+": "+no.Message)
		case err != nil && !errors.Is(err, ErrNoRepository):
			return s, fmt.Errorf("%d of %d repositories have the other zone now: %w", s.Repositories, len(repos), err)
		case err == nil:
			s.Repositories++
		}
	}
	return s, nil
}

// CopyTargets lists the zones to which the files of a repository can be copied;
// with uuid.Nil, those of any repository of the tenant.
func (m *Manager) CopyTargets(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]string, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	rows, err := m.DB.QueryContext(ctx, `SELECT z.name FROM `+copyTargets+`
		WHERE s.zone_id IN (SELECT COALESCE(zone_id, $3) FROM repositories WHERE tenant_id = $1 AND (repository_id = $2 OR $2 = $4::uuid)) AND `+allowedZone+`
		GROUP BY z.zone_id, z.name ORDER BY lower(z.name)`, tenantID, repositoryID, DefaultID, uuid.Nil)
	if err != nil {
		return nil, fmt.Errorf("list the targets of a repository: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// copies for a recall: see replicate.ZoneCopies

const recallScope = ` tenant_id = $1 AND ($2 = '00000000-0000-0000-0000-000000000000'::uuid OR repository_id = $2)`

// CopyZones lists the zones with copies of a tenant or a repository.
func (m *Manager) CopyZones(ctx context.Context, tenantID, repositoryID uuid.UUID) ([]replicate.RecallTarget, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT `+zoneColumns+` FROM storage_zones WHERE zone_id IN (
		SELECT zone_id FROM blob_copies WHERE`+recallScope+` AND object_key <> ''
		UNION SELECT zone_id FROM blob_pending WHERE`+recallScope+` AND is_copy)`+listOrder, tenantID, repositoryID)
	if err != nil {
		return nil, fmt.Errorf("list the zones with copies: %w", err)
	}
	defer rows.Close()
	var out []replicate.RecallTarget
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		t := replicate.RecallTarget{NodeID: z.ID.String(), Target: receipt.Target{Name: z.Name, Kind: "folder", Location: "storage zone " + z.ID.String()}}
		t.OlderVersions = receipt.VersionsNone
		if m.choice(z).Remote {
			t.Kind, t.OlderVersions = "bucket", receipt.VersionsNotChecked
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RemoveCopies removes the copies of a tenant or a repository from a zone.
// left: how many are still there, or being made.
func (m *Manager) RemoveCopies(ctx context.Context, tenantID, repositoryID, zone uuid.UUID) (removed, left int, err error) {
	for {
		files, err := m.files(ctx, `SELECT tenant_id, repository_id, storage_id FROM blob_copies WHERE`+recallScope+` AND zone_id = $3 LIMIT 1000`, tenantID, repositoryID, zone)
		if err != nil {
			return removed, 0, err
		}
		if len(files) == 0 {
			break
		}
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(deleteWorkers)
		for _, f := range files {
			g.Go(func() error { return m.dropCopy(gctx, f, zone) })
		}
		if err := g.Wait(); err != nil {
			return removed, 0, err
		}
	}
	for {
		n, err := m.removeBatch(ctx, recallScope+` AND zone_id = $3 AND is_copy AND state = 'removing' AND (attempts = 0 OR last_error <> '' OR due_at <= now())`, tenantID, repositoryID, zone)
		if err != nil {
			return removed, 0, err
		}
		if removed += n; n == 0 {
			break
		}
	}
	err = m.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM blob_pending WHERE`+recallScope+` AND zone_id = $3 AND is_copy)
		+ (SELECT count(*) FROM blob_copies WHERE`+recallScope+` AND zone_id = $3)`, tenantID, repositoryID, zone).Scan(&left)
	return removed, left, err
}

func (m *Manager) dropCopy(ctx context.Context, f file, zone uuid.UUID) error {
	return m.inTx(ctx, func(tx *sql.Tx) error {
		if err := lockFile(ctx, tx, f); err != nil {
			return err
		}
		var key string
		err := tx.QueryRowContext(ctx, `DELETE FROM blob_copies WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4 RETURNING object_key`,
			f.tenant, f.repo, f.ArtifactID, zone).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) || err == nil && key == "" {
			return nil
		}
		if err != nil {
			return err
		}
		return m.displace(ctx, tx, &pending{id: uuid.New(), f: f, zone: zone, key: key, copy: true})
	})
}

// measureCopies sets the metrics for the alert about copies that wait.
func (m *Manager) measureCopies(ctx context.Context) error {
	rows, err := m.DB.QueryContext(database.WithSystemScope(ctx), `SELECT z.name, count(c.zone_id), COALESCE(extract(epoch FROM now() - min(c.waiting_since)), 0)
		FROM storage_zones z LEFT JOIN blob_copies c ON c.zone_id = z.zone_id AND c.state = 'waiting'
		WHERE EXISTS (SELECT 1 FROM storage_zone_targets t WHERE t.target_id = z.zone_id) GROUP BY z.zone_id, z.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	metrics.StorageZoneCopiesWaiting.Reset()
	metrics.StorageZoneCopyOldestSeconds.Reset()
	for rows.Next() {
		var name string
		var n, age float64
		if err := rows.Scan(&name, &n, &age); err != nil {
			return err
		}
		metrics.StorageZoneCopiesWaiting.WithLabelValues(name).Set(n)
		metrics.StorageZoneCopyOldestSeconds.WithLabelValues(name).Set(age)
	}
	return rows.Err()
}
