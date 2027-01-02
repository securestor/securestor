package zones

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// A check reads every file in a zone. Files that are damaged or missing, for
// example after a drive was restored, are written again from a copy, and
// copies from the file. Then it lists what is in the zone, and reports what no
// row mentions (contents.go).

// ZoneCheck is the latest check of a zone.
type ZoneCheck struct {
	State    string `json:"state"` // open, done, stopped
	Checked  int64  `json:"files_checked"`
	Repaired int64  `json:"files_repaired"`
	Lost     int64  `json:"files_lost"` // damaged or missing, and there is no good copy
	// Unknown files are in the zone, and nothing says why. Listed is false if
	// the check did not get that far, or is from before it looked for them
	Unknown    int64      `json:"files_unknown"`
	Listed     bool       `json:"listed"`
	Findings   []Finding  `json:"findings,omitempty"` // the first ones
	LastError  string     `json:"last_error,omitempty"`
	StartedBy  string     `json:"started_by,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// StartCheck has every file of a zone read.
func (m *Manager) StartCheck(ctx context.Context, zone uuid.UUID, by string) error {
	ctx = database.WithSystemScope(ctx)
	z, err := loadZone(ctx, m.DB, zone)
	if err != nil {
		return err
	}
	if err := m.probe(ctx, z); err != nil {
		return refuse("The zone cannot be used now. Check it when it is back. %s", explain(err))
	}
	m.zonesDown.works(zone)
	m.targetsDown.works(zone)
	return m.inTx(ctx, func(tx *sql.Tx) error {
		done, err := tx.ExecContext(ctx, `INSERT INTO zone_checks (zone_id, started_by) VALUES ($1, $2)
			ON CONFLICT (zone_id) DO UPDATE SET state = 'open', phase = 'files', after_file = '', files_checked = 0, files_unknown = 0, listed = false,
				files_repaired = 0, files_lost = 0, last_error = '', attempts = 0, next_attempt_at = now(), started_by = $2, started_at = now(), finished_at = NULL
			WHERE zone_checks.state <> 'open'`, zone, by)
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err == nil && n == 0 {
			return refuse("The zone is being checked already.")
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM zone_check_findings WHERE zone_id = $1`, zone)
		return err
	})
}

// StopCheck ends a check early.
func (m *Manager) StopCheck(ctx context.Context, zone uuid.UUID) error {
	done, err := m.DB.ExecContext(database.WithSystemScope(ctx), `UPDATE zone_checks SET state = 'stopped', finished_at = now() WHERE zone_id = $1 AND state = 'open'`, zone)
	if err != nil {
		return err
	}
	if n, err := done.RowsAffected(); err == nil && n == 0 {
		return refuse("The zone is not being checked now.")
	}
	return nil
}

func (m *Manager) checks(ctx context.Context) (map[uuid.UUID]*ZoneCheck, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT zone_id, state, files_checked, files_repaired, files_lost, files_unknown, listed, last_error, started_by, started_at, finished_at FROM zone_checks`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]*ZoneCheck{}
	for rows.Next() {
		var id uuid.UUID
		var c ZoneCheck
		if err := rows.Scan(&id, &c.State, &c.Checked, &c.Repaired, &c.Lost, &c.Unknown, &c.Listed, &c.LastError, &c.StartedBy, &c.StartedAt, &c.FinishedAt); err != nil {
			return nil, err
		}
		out[id] = &c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for id, c := range out {
		if c.Lost+c.Unknown > 0 {
			if c.Findings, err = m.findings(ctx, id); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// RunChecks goes on with the checks that are open.
func (m *Manager) RunChecks(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	zones, err := m.ids(ctx, `SELECT zone_id FROM zone_checks WHERE state = 'open' AND next_attempt_at <= now()`)
	if err != nil {
		return err
	}
	for _, id := range zones {
		if err := m.runCheck(ctx, id); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.WarnContext(ctx, "the check of a storage zone is interrupted, will try again", "component", "storage", "zone_id", id, "error", err)
			if _, err := m.DB.ExecContext(ctx, `UPDATE zone_checks SET attempts = attempts + 1, last_error = left($2, 500),
				next_attempt_at = now() + least(900, 30 * power(2, least(attempts, 5))) * interval '1 second' WHERE zone_id = $1 AND state = 'open'`, id, explain(err)); err != nil {
				return err
			}
		}
	}
	return nil
}

const checkBatch = 100

func (m *Manager) runCheck(ctx context.Context, zone uuid.UUID) error {
	for {
		var phase, last string
		err := m.DB.QueryRowContext(ctx, `SELECT phase, after_file FROM zone_checks WHERE zone_id = $1 AND state = 'open'`, zone).
			Scan(&phase, &last)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // done or stopped
		}
		if err != nil {
			return err
		}
		if phase == "listing" {
			if err := m.listZone(ctx, zone); err != nil {
				return err
			}
			continue
		}
		var at file
		if k := strings.SplitN(last, "/", 3); len(k) == 3 {
			if at, err = parse(storage.BlobKey{TenantID: k[0], RepositoryID: k[1], ArtifactID: k[2]}); err != nil {
				return err
			}
		}
		table := "blob_locations"
		if phase == "copies" {
			table = "blob_copies"
		}
		files, err := m.files(ctx, `SELECT tenant_id, repository_id, storage_id FROM `+table+`
			WHERE zone_id = $1 AND object_key <> '' AND (tenant_id, repository_id, storage_id) > ($2, $3, $4)
			ORDER BY tenant_id, repository_id, storage_id LIMIT $5`, zone, at.tenant, at.repo, at.ArtifactID, checkBatch)
		if err != nil {
			return err
		}
		if len(files) == 0 {
			next := "copies"
			if phase == "copies" {
				next = "listing"
			}
			if _, err := m.DB.ExecContext(ctx, `UPDATE zone_checks SET phase = $2, after_file = '' WHERE zone_id = $1`, zone, next); err != nil {
				return err
			}
			continue
		}
		var repaired atomic.Int64
		gone := make([]bool, len(files))
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(moveWorkers)
		for i, f := range files {
			g.Go(func() error {
				fixed, lost, err := m.checkFile(gctx, f, zone, phase == "copies")
				if errors.Is(err, errChanged) || errors.Is(err, errZoneChanged) || errors.Is(err, ErrNoRepository) {
					return nil // written again or deleted just now
				}
				if fixed {
					repaired.Add(1)
				}
				gone[i] = lost
				return err
			})
		}
		if err := g.Wait(); err != nil {
			return err // this batch again
		}
		at = files[len(files)-1]
		if err := m.inTx(ctx, func(tx *sql.Tx) error {
			var lost int64
			for i, f := range files {
				if !gone[i] {
					continue
				}
				done, err := tx.ExecContext(ctx, `INSERT INTO zone_check_findings (zone_id, problem, tenant_id, repository_id, storage_id, generation, object_key)
					SELECT zone_id, 'lost', tenant_id, repository_id, storage_id, generation, object_key FROM blob_locations
					WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3 AND zone_id = $4`, f.tenant, f.repo, f.ArtifactID, zone)
				if err != nil {
					return err
				}
				n, err := done.RowsAffected()
				if err != nil {
					return err
				}
				lost += n // 0: deleted or moved just now
			}
			_, err := tx.ExecContext(ctx, `UPDATE zone_checks SET after_file = $2, files_checked = files_checked + $3,
				files_repaired = files_repaired + $4, files_lost = files_lost + $5, attempts = 0, last_error = '' WHERE zone_id = $1 AND state = 'open'`,
				zone, at.TenantID+"/"+at.RepositoryID+"/"+at.ArtifactID, len(files), repaired.Load(), lost)
			return err
		}); err != nil {
			return err
		}
	}
}

// checkFile reads one file in the zone. An error says nothing about the file.
func (m *Manager) checkFile(ctx context.Context, f file, zone uuid.UUID, isCopy bool) (repaired, lost bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, fileTimeout)
	defer cancel()
	l, err := locate(ctx, m.DB, f)
	if err != nil {
		return false, false, err
	}
	if l == nil {
		return false, false, errChanged
	}
	all, err := m.copyPlaces(ctx, f, l)
	if err != nil {
		return false, false, err
	}
	var at *location
	for i := range all {
		if all[i].zone == zone && all[i].isCopy == isCopy {
			at = &all[i]
		}
	}
	if at == nil {
		return false, false, errChanged
	}
	p, err := m.zone(ctx, at.zone, at.revision)
	if err != nil {
		return false, false, err
	}
	failed := p.check(ctx, f, at.key, l)
	if failed == nil {
		return false, false, nil
	}
	if ctx.Err() != nil || unreachable(failed) {
		return false, false, failed
	}
	if storage.StoreAnswered(failed) && !missing(failed) {
		return false, false, failed // the store refuses us, which says nothing about the file
	}
	// Nor does a bucket or drive that is gone as a whole
	z, err := loadZone(ctx, m.DB, zone)
	if err != nil {
		return false, false, err
	}
	if err := m.probe(ctx, z); err != nil {
		return false, false, err
	}
	if err := m.orChanged(ctx, f, l, nil); err != nil {
		return false, false, err
	}
	slog.WarnContext(ctx, "a stored file is damaged or missing", "component", "storage", "zone_id", zone, "storage_id", f.ArtifactID, "copy", isCopy, "error", failed)
	if isCopy {
		m.badCopy(ctx, f, zone, at.key)
		return true, false, nil // it is made again, from the file
	}
	for _, c := range all {
		if !c.isCopy {
			continue
		}
		from, err := m.zone(ctx, c.zone, c.revision)
		if err == nil {
			if err = from.check(ctx, f, c.key, l); err == nil {
				err = m.restore(ctx, f, l, p, from, &c)
			}
		}
		if err == nil {
			return true, false, nil
		}
		if ctx.Err() != nil || unreachable(err) || errors.Is(err, errChanged) || errors.Is(err, errZoneChanged) {
			return false, false, err
		}
		slog.WarnContext(ctx, "a file could not be restored from a copy", "component", "storage", "zone_id", c.zone, "storage_id", f.ArtifactID, "error", err)
	}
	return false, true, nil
}

// restore writes a file again in its zone, from a copy.
func (m *Manager) restore(ctx context.Context, f file, l *location, to, from *place, c *location) error {
	obj, err := from.read(ctx, f, c)
	if err != nil {
		return err
	}
	defer obj.Close()
	_, err = m.store(ctx, ctx, f, to, obj, l, func(n *pending, res storage.PutResult) error {
		if res.Size != l.size || res.SHA256 != l.sha256 {
			return io.ErrUnexpectedEOF
		}
		return to.check(ctx, f, n.key, l)
	})
	return err
}
