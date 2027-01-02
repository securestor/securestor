package zones

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/zones/report"
)

// reader runs the queries of a report one after another; the first error stops
// it. All see the same state of the database.
type reader struct {
	ctx context.Context
	tx  *sql.Tx
	err error
}

func (r *reader) each(query string, args []any, fn func(rows *sql.Rows) error) {
	if r.err != nil {
		return
	}
	rows, err := r.tx.QueryContext(r.ctx, query, args...)
	if err != nil {
		r.err = fmt.Errorf("collect the storage report: %w", err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		if r.err = fn(rows); r.err != nil {
			return
		}
	}
	r.err = rows.Err()
}

// storedNames are the artifacts that stored files belong to. $1 is the tenant
// and $2 the repository or NULL, as in all queries here.
const storedNames = `(SELECT a.repository_id, a.metadata->>'storage_id' AS storage_id, a.name, a.version, a.size,
		CASE WHEN regexp_replace(lower(a.checksum), '^sha256:', '') ~ '^[0-9a-f]{64}$' THEN regexp_replace(lower(a.checksum), '^sha256:', '') ELSE '' END AS sha256,
		COALESCE(a.uploaded_at, a.created_at) AS uploaded_at
	FROM artifacts a WHERE a.tenant_id = $1 AND ($2::uuid IS NULL OR a.repository_id = $2) AND COALESCE(a.metadata->>'storage_id', '') <> '')`

// unrecordedNames are those of them that only the artifact tells us about.
const unrecordedNames = storedNames + ` a WHERE NOT EXISTS (SELECT 1 FROM blob_locations l
	WHERE l.tenant_id = $1 AND l.repository_id = a.repository_id AND l.storage_id = a.storage_id)`

// Where says where the files of a tenant are, or those of one repository. With
// list it names each file, which Sign needs; otherwise it only counts them. The
// caller adds who holds the master key.
func (m *Manager) Where(ctx context.Context, tenantID uuid.UUID, repositoryID *uuid.UUID, list, appEncrypts bool) (*report.Report, error) {
	ctx = database.WithSystemScope(ctx) // zones, and changes of their rules, belong to no tenant
	tx, err := m.DB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	r := &reader{ctx: ctx, tx: tx}
	out := &report.Report{ID: uuid.New(), TenantID: tenantID, RepositoryID: repositoryID, CreatedAt: time.Now().UTC().Truncate(time.Second), Limits: report.Limits,
		Incomplete: []string{}, Zones: []report.Zone{}, Nodes: []report.Node{}, Repositories: []report.Repository{}, Moves: []report.Move{},
		Exceptions: []report.Exception{}, Changes: []report.Change{}}
	if err := tx.QueryRowContext(ctx, `SELECT name FROM tenants WHERE tenant_id = $1`, tenantID).Scan(&out.TenantName); err != nil {
		return nil, fmt.Errorf("look up the tenant: %w", err)
	}
	args := []any{tenantID, repositoryID}

	used := map[uuid.UUID]*report.Zone{}
	in := func(id uuid.UUID) *report.Zone {
		if used[id] == nil {
			used[id] = &report.Zone{ID: id}
		}
		return used[id]
	}
	why := map[string]bool{}

	r.each(`SELECT repository_id, name, COALESCE(zone_id, $3), unrecorded_files FROM repositories
		WHERE tenant_id = $1 AND ($2::uuid IS NULL OR repository_id = $2) ORDER BY lower(name), repository_id`, append(slices.Clip(args), DefaultID), func(rows *sql.Rows) error {
		var v report.Repository
		var old bool
		err := rows.Scan(&v.ID, &v.Name, &v.ZoneID, &old)
		if v.Recorded = !old; old {
			why[report.NotRecorded] = true
			in(DefaultID)
		}
		in(v.ZoneID)
		out.Repositories = append(out.Repositories, v)
		return err
	})
	if r.err == nil && repositoryID != nil {
		if len(out.Repositories) == 0 {
			return nil, ErrNoRepository
		}
		out.RepositoryName = out.Repositories[0].Name
	}

	count := func(query string, set func(z *report.Zone, n, bytes int64)) {
		r.each(query, args, func(rows *sql.Rows) error {
			var id uuid.UUID
			var n, bytes int64
			err := rows.Scan(&id, &n, &bytes)
			set(in(id), n, bytes)
			return err
		})
	}
	const mine = ` WHERE tenant_id = $1 AND ($2::uuid IS NULL OR repository_id = $2)`
	files := func(z *report.Zone, n, bytes int64) {
		z.Files, z.Bytes, out.FileCount = z.Files+n, z.Bytes+bytes, out.FileCount+n
	}
	count(`SELECT zone_id, count(*), COALESCE(sum(size), 0)::bigint FROM blob_locations`+mine+` GROUP BY 1`, files)
	count(`SELECT '`+DefaultID.String()+`'::uuid, count(*), COALESCE(sum(size), 0)::bigint FROM (SELECT DISTINCT ON (repository_id, storage_id) size FROM `+unrecordedNames+`) a HAVING count(*) > 0`,
		func(z *report.Zone, n, bytes int64) {
			files(z, n, bytes)
			why[report.NotRecorded] = true
		})
	// A copy that has to be made again may still be there
	count(`SELECT zone_id, count(*) FILTER (WHERE object_key <> ''), count(*) FILTER (WHERE state = 'waiting') FROM blob_copies`+mine+` GROUP BY 1`,
		func(z *report.Zone, n, waiting int64) { z.Copies, z.CopiesWaiting = n, waiting })
	count(`SELECT zone_id, count(*), 0 FROM blob_pending`+mine+` AND state <> 'writing' GROUP BY 1`,
		func(z *report.Zone, n, _ int64) { z.OldFiles = n })

	r.each(`SELECT repository_id, repository_name, from_name, to_name, state, reason, files_moved, files_left, created_at, finished_at FROM zone_moves`+mine+`
		ORDER BY created_at, move_id`, args, func(rows *sql.Rows) error {
		var v report.Move
		err := rows.Scan(&v.RepositoryID, &v.RepositoryName, &v.From, &v.To, &v.State, &v.Reason, &v.Files, &v.FilesLeft, &v.StartedAt, &v.FinishedAt)
		if v.State == "open" {
			why[report.Moving] = true
		}
		out.Moves = append(out.Moves, v)
		return err
	})
	r.each(`SELECT EXISTS (SELECT 1 FROM blob_locations l JOIN repositories r ON r.repository_id = l.repository_id AND r.tenant_id = l.tenant_id
			WHERE l.tenant_id = $1 AND ($2::uuid IS NULL OR l.repository_id = $2) AND l.zone_id <> COALESCE(r.zone_id, $3)),
		EXISTS (SELECT 1 FROM blob_pending p LEFT JOIN repositories r ON r.repository_id = p.repository_id AND r.tenant_id = p.tenant_id
			WHERE p.tenant_id = $1 AND ($2::uuid IS NULL OR p.repository_id = $2) AND p.state <> 'writing' AND (r.repository_id IS NULL OR p.zone_id <> COALESCE(r.zone_id, $3)))`,
		append(slices.Clip(args), DefaultID), func(rows *sql.Rows) error {
			var outside, old bool
			err := rows.Scan(&outside, &old)
			if outside {
				why[report.Moving] = true
			}
			if old {
				why[report.Removing] = true
			}
			return err
		})

	m.describe(r, out, used, args, appEncrypts)
	history(r, out, used, args)

	if r.err == nil && list {
		if out.FileCount > report.MaxFiles {
			return nil, refuse("There are %d files, and one report can list %d. Choose one repository.", out.FileCount, report.MaxFiles)
		}
		out.Files = listFiles(r, args, int(out.FileCount))
	}
	if r.err != nil {
		return nil, r.err
	}
	out.Incomplete = append(out.Incomplete, slices.Sorted(maps.Keys(why))...)
	out.Complete = len(out.Incomplete) == 0
	return out, nil
}

// describe fills in the zones that are used, their checks and the old nodes.
func (m *Manager) describe(r *reader, out *report.Report, used map[uuid.UUID]*report.Zone, args []any, appEncrypts bool) {
	r.each(`SELECT `+zoneColumns+` FROM storage_zones WHERE zone_id = ANY($1::uuid[])`+listOrder, []any{pq.Array(slices.Collect(maps.Keys(used)))}, func(rows *sql.Rows) error {
		rec, err := scanZone(rows)
		if err != nil {
			return err
		}
		z := used[rec.ID]
		z.Name, z.Kind, z.Confined, z.Online, z.CreatedAt = rec.Name, rec.Kind, rec.Confined, rec.Online, rec.CreatedAt
		if rec.Confined {
			z.SameFile = rec.SameFile
		}
		set := rec.Settings
		switch rec.Kind {
		case KindObjectStore:
			z.Place, z.Region, z.Endpoint, z.Encrypted = bucketName(set), set.Region, set.Endpoint, true
			if z.Endpoint == "" {
				z.Endpoint = set.AccountURL
			}
		case KindFolder:
			z.Place, z.StatedPlace, z.InBackup = "folder "+set.Folder, set.Location, rec.InBackup
		default:
			z.Place, z.InBackup = "the server's own disks", true
			if s := m.Default.Own().Store(); rec.Kind == KindDefault && s != nil {
				z.Place, z.InBackup = s.String(), false
			}
		}
		z.AppEncrypts = appEncrypts
		out.Zones = append(out.Zones, *z)
		return nil
	})
	at := map[uuid.UUID]*report.Zone{}
	for i := range out.Zones {
		at[out.Zones[i].ID] = &out.Zones[i]
	}
	r.each(`SELECT c.zone_id, c.state, c.started_at, c.finished_at, c.listed, c.files_repaired,
			(SELECT count(*) FROM zone_check_findings f JOIN blob_locations l USING (tenant_id, repository_id, storage_id, generation)
				WHERE f.zone_id = c.zone_id AND l.zone_id = c.zone_id AND f.problem = 'lost' AND f.tenant_id = $1 AND ($2::uuid IS NULL OR f.repository_id = $2)),
			(SELECT count(*) FROM zone_check_findings f WHERE f.zone_id = c.zone_id AND f.problem = 'unknown' AND f.tenant_id = $1 AND ($2::uuid IS NULL OR f.repository_id = $2)),
			CASE WHEN z.kind = 'object_store' THEN c.files_unknown ELSE 0 END
		FROM zone_checks c JOIN storage_zones z USING (zone_id) WHERE c.zone_id = ANY($3::uuid[])`, append(slices.Clip(args), pq.Array(slices.Collect(maps.Keys(at)))), func(rows *sql.Rows) error {
		var id uuid.UUID
		var c report.Check
		if err := rows.Scan(&id, &c.State, &c.StartedAt, &c.FinishedAt, &c.Listed, &c.Repaired, &c.Lost, &c.Unknown, &c.UnknownOwner); err != nil {
			return err
		}
		at[id].Check = &c
		return nil
	})
	r.each(`SELECT node_name, COALESCE(node_type, 'local'), CASE WHEN COALESCE(s3_bucket, '') <> '' THEN 's3://' || s3_bucket || COALESCE('/' || NULLIF(trim(both '/' from s3_path_prefix), ''), '') ELSE node_path END
		FROM replication_nodes WHERE tenant_id = $1 AND (is_active OR converting_since IS NOT NULL) ORDER BY node_name`, args[:1], func(rows *sql.Rows) error {
		var n report.Node
		err := rows.Scan(&n.Name, &n.Kind, &n.Place)
		out.Nodes = append(out.Nodes, n)
		return err
	})
	r.each(`SELECT statement, stated_at FROM storage_statements WHERE subject = 'backup_place'`, nil, func(rows *sql.Rows) error {
		out.BackupPlace = &report.Statement{}
		return rows.Scan(&out.BackupPlace.Text, &out.BackupPlace.At)
	})
}

// bucketName is the address of a bucket without its server.
func bucketName(s Settings) string {
	name := s.Bucket
	if p := strings.Trim(s.Prefix, "/"); p != "" {
		name += "/" + p
	}
	switch s.Backend {
	case "gcs":
		return "gs://" + name
	case "azure":
		return "azure://" + name
	}
	return s.Backend + "://" + name
}

// history adds what the audit log says: exceptions of the tenant, and changes of
// the rules of its zones. A platform administrator's changes are in the log of
// another tenant, so only what concerns the zone is taken from it.
func history(r *reader, out *report.Report, used map[uuid.UUID]*report.Zone, args []any) {
	r.each(`SELECT timestamp, action, COALESCE(new_value, ''), COALESCE(metadata, '{}') FROM audit_logs
		WHERE tenant_id = $1 AND event_type = 'storage_zones' AND (action = 'storage_zone_exception'
			AND ($2::uuid IS NULL OR COALESCE(metadata->'repositories', '[]') ? (SELECT name FROM repositories WHERE repository_id = $2))
			OR action IN ('storage_zone_same_file', 'storage_zone_same_file_refused')
			AND ($2::uuid IS NULL OR resource_id = $2::text OR metadata->>'confined_repository' = (SELECT name FROM repositories WHERE repository_id = $2)))
		ORDER BY timestamp, log_id`, args, func(rows *sql.Rows) error {
		var e report.Exception
		var raw []byte
		if err := rows.Scan(&e.At, &e.Action, &e.To, &raw); err != nil {
			return err
		}
		var more struct {
			Repositories []string `json:"repositories"`
			Reason       string   `json:"reason"`
			Confined     string   `json:"confined_repository"`
		}
		if err := json.Unmarshal(raw, &more); err != nil {
			return fmt.Errorf("read an audit event: %w", err)
		}
		e.Repositories, e.Reason = more.Repositories, more.Reason
		if more.Confined != "" {
			e.Repositories = []string{more.Confined}
		}
		e.Action = strings.TrimPrefix(e.Action, "storage_zone_")
		if e.Action == "exception" {
			e.Action = "left"
		}
		out.Exceptions = append(out.Exceptions, e)
		return nil
	})
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id.String())
	}
	r.each(`SELECT timestamp, resource_id, action, COALESCE(old_value, ''), COALESCE(new_value, ''), COALESCE(metadata, '{}') FROM audit_logs
		WHERE event_type = 'storage_zones' AND resource_type = 'storage_zone' AND resource_id = ANY($1) AND success
			AND action IN ('storage_zone_created', 'storage_zone_changed', 'storage_zone_opened', 'storage_zone_confined', 'storage_zone_targets_changed', 'storage_zone_made_main', 'storage_node_converted')
		ORDER BY timestamp, log_id`, []any{pq.Array(ids)}, func(rows *sql.Rows) error {
		var c report.Change
		var raw []byte
		if err := rows.Scan(&c.At, &c.ZoneID, &c.Action, &c.From, &c.To, &raw); err != nil {
			return err
		}
		var more map[string]any
		if err := json.Unmarshal(raw, &more); err != nil {
			return fmt.Errorf("read an audit event: %w", err)
		}
		c.Action = strings.TrimPrefix(strings.TrimPrefix(c.Action, "storage_zone_"), "storage_")
		if c.Action == "node_converted" {
			c.From, c.To = "", "" // IDs
		}
		c.Reason, _ = more["reason"].(string)
		for _, rule := range []string{"confined", "online_lookups", "in_backup", "connection_changed"} {
			if v, ok := more[rule].(bool); ok {
				if c.Rules == nil {
					c.Rules = map[string]bool{}
				}
				c.Rules[rule] = v
			}
		}
		out.Changes = append(out.Changes, c)
		return nil
	})
	r.each(`SELECT seq, entry_hash, created_at, key_id FROM audit_chain_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, args[:1], func(rows *sql.Rows) error {
		var hash []byte
		out.AuditLog = &report.Checkpoint{}
		err := rows.Scan(&out.AuditLog.Seq, &hash, &out.AuditLog.CreatedAt, &out.AuditLog.KeyID)
		out.AuditLog.EntryHash = hex.EncodeToString(hash)
		return err
	})
}

// listFiles names every file with its copies.
func listFiles(r *reader, args []any, n int) []report.File {
	type id struct {
		repo    uuid.UUID
		storage string
	}
	copies := map[id][]report.Copy{}
	r.each(`SELECT repository_id, storage_id, zone_id, stored_at, state = 'waiting', object_key <> '' FROM blob_copies
		WHERE tenant_id = $1 AND ($2::uuid IS NULL OR repository_id = $2) ORDER BY zone_id`, args, func(rows *sql.Rows) error {
		var k id
		var c report.Copy
		var there bool
		if err := rows.Scan(&k.repo, &k.storage, &c.ZoneID, &c.Since, &c.Waiting, &there); err != nil {
			return err
		}
		if !there {
			c.Since = nil
		}
		copies[k] = append(copies[k], c)
		return nil
	})
	out := make([]report.File, 0, n)
	// Before zone_since was recorded, a file that was never moved is in its
	// zone since it was stored
	r.each(`SELECT * FROM (
		SELECT DISTINCT ON (l.repository_id, l.storage_id) l.repository_id, l.storage_id, COALESCE(a.name, l.storage_id) AS name, COALESCE(a.version, ''), COALESCE(a.sha256, ''),
			COALESCE(a.size, l.size), l.zone_id,
			COALESCE(l.zone_since, CASE WHEN NOT EXISTS (SELECT 1 FROM zone_moves v WHERE v.tenant_id = $1 AND v.repository_id = l.repository_id) THEN l.stored_at END),
			false, EXISTS (SELECT 1 FROM zone_check_findings f WHERE f.problem = 'lost' AND f.zone_id = l.zone_id AND f.tenant_id = $1
				AND f.repository_id = l.repository_id AND f.storage_id = l.storage_id AND f.generation = l.generation)
		FROM blob_locations l LEFT JOIN `+storedNames+` a ON a.repository_id = l.repository_id AND a.storage_id = l.storage_id
		WHERE l.tenant_id = $1 AND ($2::uuid IS NULL OR l.repository_id = $2)
		ORDER BY l.repository_id, l.storage_id, a.name, a.version) recorded
	UNION ALL SELECT * FROM (
		SELECT DISTINCT ON (repository_id, storage_id) repository_id, storage_id, name, version, sha256, size, $3::uuid, uploaded_at AT TIME ZONE 'UTC', true, false
		FROM `+unrecordedNames+` ORDER BY repository_id, storage_id, name, version) old
	ORDER BY 1, 3, 4, 2`, append(slices.Clip(args), DefaultID), func(rows *sql.Rows) error {
		var f report.File
		var k id
		var lost bool
		if err := rows.Scan(&f.RepositoryID, &k.storage, &f.Name, &f.Version, &f.SHA256, &f.Size, &f.ZoneID, &f.Since, &f.NotRecorded, &lost); err != nil {
			return err
		}
		if lost {
			f.Found = report.Lost
		}
		k.repo = f.RepositoryID
		f.Copies = copies[k]
		out = append(out, f)
		return nil
	})
	return out
}
