package replicate

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/database"
)

// Storage nodes are from before storage zones. A node can be replaced by a
// zone (zones.Manager.ConvertNode); afterwards it is retired here.

// TenantNode is a storage node and whose it is.
type TenantNode struct {
	StorageNode
	TenantID   uuid.UUID
	TenantName string
	Active     bool
	ZoneID     uuid.NullUUID // the zone that replaces or has replaced it
	Since      *time.Time    // it is being replaced since
}

// Remote reports whether the node is a bucket.
func (n StorageNode) Remote() bool { return n.remote() }

// Address names the bucket or the folder, without credentials.
func (n StorageNode) Address() string {
	if n.remote() {
		return n.address()
	}
	return filepath.Clean(n.Path)
}

// Nodes lists the storage nodes of all tenants.
func Nodes(ctx context.Context, db *sql.DB) ([]TenantNode, error) {
	ctx = database.WithSystemScope(ctx)
	rows, err := db.QueryContext(ctx, `SELECT n.id::text, n.tenant_id, t.name, COALESCE(n.is_active, false), n.zone_id, n.converting_since
		FROM replication_nodes n JOIN tenants t ON t.tenant_id = n.tenant_id ORDER BY lower(t.name), n.priority, n.node_name`)
	if err != nil {
		return nil, fmt.Errorf("list the storage nodes: %w", err)
	}
	defer rows.Close()
	var out []TenantNode
	var tenants []uuid.UUID
	for rows.Next() {
		var n TenantNode
		if err := rows.Scan(&n.ID, &n.TenantID, &n.TenantName, &n.Active, &n.ZoneID, &n.Since); err != nil {
			return nil, err
		}
		out = append(out, n)
		if !slices.Contains(tenants, n.TenantID) {
			tenants = append(tenants, n.TenantID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	details := map[string]StorageNode{}
	for _, t := range tenants {
		nodes, err := queryNodes(ctx, db, t.String(), false)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			details[n.ID] = n
		}
	}
	for i := range out {
		out[i].StorageNode = details[out[i].ID]
	}
	return slices.DeleteFunc(out, func(n TenantNode) bool { return n.ID == "" }), nil // deleted meanwhile
}

// Retire removes the copies on one node, and then the node. It reports whether
// that is finished; otherwise it is called again. A node that the server's
// settings name stays in the list, switched off, because it would be added
// again.
func (m *Recalls) Retire(ctx context.Context, tenantID uuid.UUID, nodeID string) (bool, error) {
	ctx = database.WithSystemScope(ctx)
	if _, err := m.DB.ExecContext(ctx, `UPDATE replication_nodes SET is_active = false, updated_at = now() WHERE tenant_id = $1 AND id::text = $2 AND is_active`, tenantID, nodeID); err != nil {
		return false, err
	}
	// Copies that began before are still written to it
	var making bool
	if err := m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM copies_in_progress WHERE tenant_id = $1 AND expires_at >= now())`, tenantID).Scan(&making); err != nil || making {
		return false, err
	}
	nodes, err := m.nodes(ctx, tenantID)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(nodes, func(n StorageNode) bool { return n.ID == nodeID })
	if i < 0 {
		return true, nil
	}
	n := nodes[i]
	if !n.Temporary() {
		known, err := m.repositories(ctx, &Recall{TenantID: tenantID})
		if err != nil {
			return false, err
		}
		dirs := make([]string, len(known), len(known)+1)
		for j, id := range known {
			dirs[j] = id.String()
		}
		if shared, err := m.shared(ctx, tenantID, n); err != nil {
			return false, err
		} else if !shared {
			dirs = append(dirs, proxyDir)
		}
		rctx, cancel := context.WithTimeout(ctx, treeRemovalTimeout)
		defer cancel()
		if err := m.Copies.removeDirs(rctx, n, dirs); err != nil {
			return false, fmt.Errorf("remove the copies from the node %s: %w", n.NodeName, err)
		}
	}
	if slices.ContainsFunc(parseStorageNodes(), func(e StorageNode) bool { return e.ID == n.NodeName }) {
		_, err = m.DB.ExecContext(ctx, `UPDATE replication_nodes SET converting_since = NULL, updated_at = now() WHERE tenant_id = $1 AND id::text = $2`, tenantID, nodeID)
	} else {
		_, err = m.DB.ExecContext(ctx, `DELETE FROM replication_nodes WHERE tenant_id = $1 AND id::text = $2`, tenantID, nodeID)
	}
	return err == nil, err
}

// removeDirs removes folders with all copies in them from a node.
func (c *Copies) removeDirs(ctx context.Context, n StorageNode, dirs []string) error {
	if !n.remote() {
		return c.removeLocal(ctx, n, dirs)
	}
	for _, dir := range dirs {
		keys, err := n.listObjects(ctx, dir+"/")
		if err != nil {
			return err
		}
		if err := n.deleteObjects(ctx, keys); err != nil {
			return err
		}
	}
	return nil
}

// Waiting is one file that some nodes did not get yet.
type Waiting struct {
	TenantID, RepositoryID uuid.UUID
	StorageID              string
	Nodes                  []string
}

// NoteResult writes down which nodes a file still has to be copied to, or that
// it is finished. failed is empty when it is on every node.
func NoteResult(ctx context.Context, db *sql.DB, w Waiting, failed []string) error {
	ctx = database.WithTenantScope(ctx, w.TenantID)
	if len(failed) == 0 {
		_, err := db.ExecContext(ctx, `DELETE FROM node_copies_waiting WHERE tenant_id = $1 AND repository_id = $2 AND storage_id = $3`, w.TenantID, w.RepositoryID, w.StorageID)
		return err
	}
	_, err := db.ExecContext(ctx, `INSERT INTO node_copies_waiting (tenant_id, repository_id, storage_id, node_ids, next_attempt_at)
		VALUES ($1, $2, $3, $4, now() + interval '1 minute')
		ON CONFLICT (tenant_id, repository_id, storage_id) DO UPDATE SET node_ids = $4, attempts = node_copies_waiting.attempts + 1,
			next_attempt_at = now() + least(3600, 60 * power(2, least(node_copies_waiting.attempts + 1, 6))) * interval '1 second'`,
		w.TenantID, w.RepositoryID, w.StorageID, pq.Array(failed))
	return err
}

// Due takes files that are to be tried again. Each is taken for an hour, in
// case this server stops.
func Due(ctx context.Context, db *sql.DB, limit int) ([]Waiting, error) {
	rows, err := db.QueryContext(database.WithSystemScope(ctx), `
		WITH d AS MATERIALIZED (SELECT tenant_id, repository_id, storage_id FROM node_copies_waiting WHERE next_attempt_at <= now() ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED)
		UPDATE node_copies_waiting u SET next_attempt_at = now() + interval '1 hour' FROM d
		WHERE u.tenant_id = d.tenant_id AND u.repository_id = d.repository_id AND u.storage_id = d.storage_id
		RETURNING u.tenant_id, u.repository_id, u.storage_id, u.node_ids`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Waiting
	for rows.Next() {
		var w Waiting
		if err := rows.Scan(&w.TenantID, &w.RepositoryID, &w.StorageID, pq.Array(&w.Nodes)); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CountWaiting returns how many of the tenant's files some node did not get yet.
func CountWaiting(ctx context.Context, db *sql.DB, tenantID uuid.UUID) (n int, err error) {
	err = db.QueryRowContext(database.WithTenantScope(ctx, tenantID), `SELECT count(*) FROM node_copies_waiting WHERE tenant_id = $1`, tenantID).Scan(&n)
	return n, err
}
