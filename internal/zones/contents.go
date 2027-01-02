package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/storage"
)

// Finding is a difference between what is in a zone and what should be there.
type Finding struct {
	Problem      string     `json:"problem"` // lost, unknown
	TenantID     *uuid.UUID `json:"tenant_id,omitempty"`
	RepositoryID *uuid.UUID `json:"repository_id,omitempty"`
	StorageID    string     `json:"storage_id,omitempty"`
	Key          string     `json:"key"`
	FoundAt      time.Time  `json:"found_at"`
}

const (
	shownFindings = 50
	keptUnknown   = 10_000 // that are written down; all are counted
	listBatch     = 1000
)

func (m *Manager) findings(ctx context.Context, zone uuid.UUID) ([]Finding, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT problem, tenant_id, repository_id, storage_id, object_key, found_at FROM zone_check_findings
		WHERE zone_id = $1 ORDER BY problem, object_key LIMIT $2`, zone, shownFindings)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.Problem, &f.TenantID, &f.RepositoryID, &f.StorageID, &f.Key, &f.FoundAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

var errNotOpen = errors.New("the check was stopped")

// listZone goes through everything in the zone and writes down what no row
// mentions. If it is interrupted it starts again. Only what SecureStor would
// have written is looked at: other objects in the bucket are not its business.
func (m *Manager) listZone(ctx context.Context, zone uuid.UUID) error {
	z, err := loadZone(ctx, m.DB, zone)
	if err != nil {
		return err
	}
	if err := m.probe(ctx, z); err != nil { // an empty list would look like a clean zone
		return err
	}
	p, err := m.zone(ctx, zone, z.revision)
	if err != nil {
		return err
	}
	if _, err := m.DB.ExecContext(ctx, `DELETE FROM zone_check_findings WHERE zone_id = $1 AND problem = 'unknown'`, zone); err != nil {
		return err
	}
	var batch []storage.BlobKey // in an object store only ArtifactID is set: the key
	var unknown int64
	flush := func() error {
		var open bool
		if err := m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM zone_checks WHERE zone_id = $1 AND state = 'open')`, zone).Scan(&open); err != nil {
			return err
		}
		if !open {
			return errNotOpen
		}
		strange, err := m.unnamed(ctx, p, batch)
		batch = batch[:0]
		if err != nil || len(strange) == 0 {
			return err
		}
		// It may have been removed in between, and its row after it
		there := strange[:0]
		for _, k := range strange {
			if ok, err := p.has(ctx, k); err != nil {
				return err
			} else if ok {
				there = append(there, k)
			}
		}
		if strange, err = m.unnamed(ctx, p, there); err != nil {
			return err
		}
		for _, k := range strange {
			if unknown++; unknown > keptUnknown {
				continue
			}
			if _, err := m.DB.ExecContext(ctx, `INSERT INTO zone_check_findings (zone_id, problem, tenant_id, repository_id, object_key)
				VALUES ($1, 'unknown', NULLIF($2, '')::uuid, NULLIF($3, '')::uuid, $4)`, zone, k.TenantID, k.RepositoryID, printable(k.ArtifactID)); err != nil {
				return err
			}
		}
		return nil
	}
	add := func(k storage.BlobKey) error {
		if batch = append(batch, k); len(batch) < listBatch {
			return nil
		}
		return flush()
	}
	if p.own != nil {
		err = p.own.WalkAll(ctx, add)
	} else {
		err = p.store.List(ctx, "files/", func(key string, _ int64) error { return add(storage.BlobKey{ArtifactID: key}) })
	}
	if err == nil {
		err = flush()
	}
	if errors.Is(err, errNotOpen) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list the storage zone: %w", err)
	}
	// A drive that went away meanwhile may have looked empty
	if err := m.probe(ctx, z); err != nil {
		return err
	}
	_, err = m.DB.ExecContext(ctx, `UPDATE zone_checks SET state = 'done', listed = true, files_unknown = $2, last_error = '', finished_at = now()
		WHERE zone_id = $1 AND state = 'open'`, zone, unknown)
	return err
}

// printable makes a name fit for the database: on a disk it can be any bytes.
func printable(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

// unnamed returns those files in a zone that should not be there.
func (m *Manager) unnamed(ctx context.Context, p *place, list []storage.BlobKey) ([]storage.BlobKey, error) {
	if len(list) == 0 {
		return nil, nil
	}
	tenants, repos, keys := make([]sql.NullString, len(list)), make([]sql.NullString, len(list)), make([]string, len(list))
	for i, k := range list {
		tenants[i], repos[i] = sql.NullString{String: k.TenantID, Valid: k.TenantID != ""}, sql.NullString{String: k.RepositoryID, Valid: k.RepositoryID != ""}
		keys[i] = printable(k.ArtifactID)
	}
	named := func(table string) string {
		return ` AND NOT EXISTS (SELECT 1 FROM ` + table + ` x WHERE x.object_key = k.key AND x.zone_id = $4
			AND (k.tenant IS NULL OR x.tenant_id = k.tenant AND x.repository_id = k.repo))`
	}
	query := `SELECT k.n FROM unnest($1::uuid[], $2::uuid[], $3::text[]) WITH ORDINALITY AS k(tenant, repo, key, n)
		WHERE true` + named("blob_locations") + named("blob_copies") + named("blob_pending")
	if p.id == DefaultID {
		// Files from before zones that are not recorded yet, or never will be
		// because they belong to a product
		query += ` AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = k.repo AND r.tenant_id = k.tenant AND r.unrecorded_files)
			AND NOT EXISTS (SELECT 1 FROM products r WHERE r.product_id = k.repo AND r.tenant_id = k.tenant)`
	}
	rows, err := m.DB.QueryContext(ctx, query+` ORDER BY k.n`, pq.Array(tenants), pq.Array(repos), pq.Array(keys), p.id)
	if err != nil {
		return nil, fmt.Errorf("look up listed files: %w", err)
	}
	defer rows.Close()
	var out []storage.BlobKey
	for rows.Next() {
		var n int
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, list[n-1])
	}
	return out, rows.Err()
}

// has reports whether a file is still there.
func (p *place) has(ctx context.Context, k storage.BlobKey) (bool, error) {
	var err error
	if p.own != nil {
		_, err = p.own.Stat(ctx, k)
	} else {
		_, err = p.store.Size(ctx, k.ArtifactID)
	}
	switch {
	case err == nil:
		return true, nil
	case missing(err):
		return false, nil
	case ctx.Err() != nil || unreachable(err) || p.own == nil:
		return false, err
	}
	return true, nil // its description is damaged, so it is there
}
