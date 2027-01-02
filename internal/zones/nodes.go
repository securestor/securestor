package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/replicate"
	"github.com/securestor/securestor/internal/storage"
)

// A storage node is from before storage zones: a folder or bucket of one
// tenant that gets copies of the files in Default. ConvertNode makes a zone in
// the same place, which gets the copies instead. When they are there, the
// copies on the node are removed, and the node with them.

// Node is a storage node as the platform administrator sees it.
type Node struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	TenantID   uuid.UUID  `json:"tenant_id"`
	Tenant     string     `json:"tenant"`
	Kind       string     `json:"kind"` // folder or bucket
	Location   string     `json:"location"`
	Active     bool       `json:"active"`
	Problem    string     `json:"problem,omitempty"` // why it cannot be made a zone
	ZoneID     *uuid.UUID `json:"zone_id,omitempty"`
	Converting *time.Time `json:"converting_since,omitempty"`
	Left       int64      `json:"files_left"` // that the zone does not have yet
}

// Nodes lists the storage nodes of all tenants.
func (m *Manager) Nodes(ctx context.Context) ([]Node, error) {
	ctx = database.WithSystemScope(ctx)
	all, err := replicate.Nodes(ctx, m.DB)
	if err != nil {
		return nil, err
	}
	out := []Node{}
	for _, n := range all {
		v := Node{ID: n.ID, Name: n.NodeName, TenantID: n.TenantID, Tenant: n.TenantName, Kind: "folder", Location: n.Address(), Active: n.Active, Converting: n.Since}
		if n.Remote() {
			v.Kind = "bucket"
		}
		if n.ZoneID.Valid {
			v.ZoneID = &n.ZoneID.UUID
		}
		if n.Since != nil && n.ZoneID.Valid {
			if v.Left, err = m.leftForNode(ctx, n.TenantID, n.ZoneID.UUID); err != nil {
				return nil, err
			}
		} else {
			_, v.Problem = m.zoneOfNode(n)
		}
		out = append(out, v)
	}
	return out, nil
}

// zoneOfNode describes the zone that could replace a node, or why none can.
func (m *Manager) zoneOfNode(n replicate.TenantNode) (Input, string) {
	in := Input{Kind: KindFolder}
	switch {
	case n.Temporary():
		return in, "The node is in the temporary storage of a server and has no copies. Delete it instead."
	case n.Remote():
		if m.NoObjectStores != "" {
			return in, m.NoObjectStores
		}
		in.Kind = KindObjectStore
		endpoint := n.S3Endpoint
		if endpoint != "" && !strings.Contains(endpoint, "://") {
			scheme := "http://"
			if n.S3UseSSL {
				scheme = "https://"
			}
			endpoint = scheme + endpoint
		}
		region := n.S3Region
		if region == "" {
			region = "us-east-1"
		}
		in.Connection = &storage.ObjectStoreCheck{ObjectStoreConfig: storage.ObjectStoreConfig{Backend: "s3", Bucket: n.S3Bucket,
			Prefix: path.Join(strings.Trim(n.S3PathPrefix, "/"), "storage-zone"), Region: region, Endpoint: endpoint, ForcePathStyle: true},
			AccessKeyID: n.S3AccessKey, SecretAccessKey: n.S3SecretKey}
		return in, ""
	case n.NodeType == "local" || n.NodeType == "":
		for _, f := range m.Folders {
			if filepath.Clean(f.Path) == filepath.Clean(n.Path) {
				in.Folder = f.Name
				return in, ""
			}
		}
		return in, "The administrator of the server has to approve the folder first: add it to STORAGE_ZONE_DIRS on every server."
	}
	return in, "Nodes of this kind never got copies. Delete it instead."
}

// ConvertNode replaces a node by a zone. Nodes of other tenants in the same
// place are replaced with it. A failed test of the connection is in the result.
func (m *Manager) ConvertNode(ctx context.Context, nodeID, name, by string) (uuid.UUID, *storage.CheckResult, error) {
	ctx = database.WithSystemScope(ctx)
	all, err := replicate.Nodes(ctx, m.DB)
	if err != nil {
		return uuid.Nil, nil, err
	}
	var node *replicate.TenantNode
	for i := range all {
		if all[i].ID == nodeID {
			node = &all[i]
		}
	}
	if node == nil {
		return uuid.Nil, nil, refuse("There is no such storage node any more. Reload the page.")
	}
	if node.ZoneID.Valid {
		return uuid.Nil, nil, refuse("The node is replaced by a zone already.")
	}
	in, problem := m.zoneOfNode(*node)
	if problem != "" {
		return uuid.Nil, nil, refuse("%s", problem)
	}
	var ids []string
	tenants := []uuid.UUID{}
	for _, n := range all {
		if n.Remote() == node.Remote() && n.Address() == node.Address() && !n.ZoneID.Valid {
			s, err := replicate.ReadState(ctx, m.DB, n.TenantID, uuid.Nil)
			if err != nil {
				return uuid.Nil, nil, err
			}
			if !s.TenantOn {
				return uuid.Nil, nil, refuse("Copying is turned off for %s, so the zone would stay empty and the copies on the node would be lost. Turn copying on, or recall the copies and delete the node.", n.TenantName)
			}
			ids, tenants = append(ids, n.ID), append(tenants, n.TenantID)
		}
	}
	if hosts, err := m.serversWithoutCopies(ctx); err != nil {
		return uuid.Nil, nil, err
	} else if len(hosts) > 0 {
		return uuid.Nil, nil, refuse("Every server must run this version first. Not ready: %s. If you have just stopped or updated it, wait two minutes.", strings.Join(hosts, ", "))
	}
	var confined bool
	if err := m.DB.QueryRowContext(ctx, `SELECT confined FROM storage_zones WHERE zone_id = $1`, DefaultID).Scan(&confined); err != nil {
		return uuid.Nil, nil, err
	}
	if confined {
		return uuid.Nil, nil, refuse("Files may not leave the zone Default, so it has no copies on storage nodes.")
	}
	if name = strings.TrimSpace(name); name == "" {
		name = node.NodeName
	}
	about, no := "Made from a storage node", false
	in.Name, in.Description, in.AllTenants, in.TenantIDs, in.By = &name, &about, &no, &tenants, by
	id, res, err := m.Create(ctx, in)
	if err != nil || id == uuid.Nil {
		return id, res, err
	}
	undo := func(err error) (uuid.UUID, *storage.CheckResult, error) {
		if _, derr := m.DeleteZone(ctx, id); derr != nil {
			slog.ErrorContext(ctx, "a zone for a storage node is left, although the node was not replaced", "component", "storage", "zone_id", id, "error", derr)
		}
		return uuid.Nil, nil, err
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		if err := rulesLock(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO storage_zone_targets (zone_id, target_id, created_by) VALUES ($1, $2, $3)`, DefaultID, id, by); err != nil {
			return err
		}
		if err := confinedTargets(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE storage_zones SET copies_checked_at = NULL WHERE zone_id = $1`, DefaultID); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `UPDATE replication_nodes SET zone_id = $1, converting_since = now(), updated_at = now() WHERE id::text = ANY ($2) AND zone_id IS NULL`, id, pq.Array(ids))
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err != nil {
			return err
		} else if int(n) != len(ids) {
			return refuse("The storage nodes have just changed. Reload the page and try again.")
		}
		return nil
	})
	if err != nil {
		return undo(err)
	}
	return id, res, nil
}

// leftForNode counts the files of a tenant in Default that should have a copy
// in the zone, and have none.
func (m *Manager) leftForNode(ctx context.Context, tenantID, zone uuid.UUID) (n int64, err error) {
	err = m.DB.QueryRowContext(ctx, `SELECT count(*) FROM blob_locations l JOIN storage_zones z ON z.zone_id = $2
		WHERE l.tenant_id = $1 AND l.zone_id = $3 AND `+copyAllowed("l.tenant_id", "l.repository_id", "l.storage_id", "l.zone_id")+`
		  AND NOT EXISTS (SELECT 1 FROM blob_copies c WHERE c.tenant_id = l.tenant_id AND c.repository_id = l.repository_id AND c.storage_id = l.storage_id
			AND c.zone_id = $2 AND c.state = 'stored' AND c.generation = l.generation)`, tenantID, zone, DefaultID).Scan(&n)
	return n, err
}

// FinishNodes retires the nodes whose zone has all files by now.
func (m *Manager) FinishNodes(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	if m.RetireNode == nil {
		return nil
	}
	// The zone was deleted, or gets no copies any more: the node stays
	if _, err := m.DB.ExecContext(ctx, `UPDATE replication_nodes n SET converting_since = NULL, zone_id = NULL WHERE converting_since IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM storage_zone_targets t WHERE t.zone_id = $1 AND t.target_id = n.zone_id)`, DefaultID); err != nil {
		return err
	}
	all, err := replicate.Nodes(ctx, m.DB)
	if err != nil {
		return err
	}
	var failed error // a node that is down does not hold up the others
	for _, n := range all {
		if n.Since == nil || !n.ZoneID.Valid {
			continue
		}
		s, err := replicate.ReadState(ctx, m.DB, n.TenantID, uuid.Nil)
		if err != nil {
			return err
		}
		var unrecorded bool
		if err := m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repositories WHERE tenant_id = $1 AND unrecorded_files AND COALESCE(zone_id, $2) = $2)`, n.TenantID, DefaultID).Scan(&unrecorded); err != nil {
			return err
		}
		if !s.TenantOn || unrecorded {
			continue // turned off meanwhile, so no copies are made; or not all files are known yet
		}
		left, err := m.leftForNode(ctx, n.TenantID, n.ZoneID.UUID)
		if err != nil {
			return err
		}
		if left > 0 {
			continue
		}
		done, err := m.RetireNode(ctx, n.TenantID, n.ID)
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("remove the storage node %s: %w", n.NodeName, err))
		}
		if done {
			slog.InfoContext(ctx, "a storage node is replaced by a storage zone", "component", "storage", "node_id", n.ID, "zone_id", n.ZoneID.UUID)
		}
	}
	return failed
}
