package replicate

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/database"
)

// Temporary reports whether a node is in storage that is deleted with the
// server: STORAGE_PATH when STORAGE_TEMPORARY is set, as the Helm chart does
// for pods whose files are in an object store. It gets no copies, and there is
// nothing to remove from it.
func (n StorageNode) Temporary() bool {
	if n.remote() || !strings.EqualFold(config.GetEnvWithFallback("STORAGE_TEMPORARY", ""), "true") {
		return false
	}
	return within(config.GetEnvWithFallback("STORAGE_PATH", "./data"), n.Path)
}

func within(root, p string) bool {
	root, err1 := filepath.Abs(root)
	p, err2 := filepath.Abs(p)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(root, p)
	return err == nil && filepath.IsLocal(rel)
}

// SameDisk reports whether a local node is on the same filesystem as one of
// the folders with the original files. If that cannot be found out it says no.
func SameDisk(nodePath string, originals []string) bool {
	node, ok := device(nodePath)
	if !ok {
		return false
	}
	for _, o := range originals {
		if d, ok := device(o); ok && d == node {
			return true
		}
	}
	return false
}

// device returns the filesystem of a folder, or of the closest one above it
// that exists: a node's folder is made with its first copy.
func device(p string) (uint64, bool) {
	p, err := filepath.Abs(p)
	if err != nil {
		return 0, false
	}
	for {
		info, err := os.Stat(p)
		if err == nil {
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return 0, false
			}
			return uint64(st.Dev), true //nolint:unconvert // the type differs by platform
		}
		if !os.IsNotExist(err) || p == filepath.Dir(p) {
			return 0, false
		}
		p = filepath.Dir(p)
	}
}

// CountTargets returns how many nodes get the tenant's new copies, if copying
// is on. Those in REPLICATION_BUCKETS are saved with the first copy.
func CountTargets(ctx context.Context, db *sql.DB, tenantID uuid.UUID) (int, error) {
	rows, err := db.QueryContext(database.WithTenantScope(ctx, tenantID), `
		SELECT node_name, node_path, COALESCE(NULLIF(node_type, ''), 'local'), is_active
		FROM replication_nodes WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	nodes, saved := []StorageNode{}, map[string]bool{}
	for rows.Next() {
		var n StorageNode
		var active bool
		if err := rows.Scan(&n.NodeName, &n.Path, &n.NodeType, &active); err != nil {
			return 0, err
		}
		saved[n.NodeName] = true
		if active && (n.remote() || n.NodeType == "local") {
			nodes = append(nodes, n)
		}
	}
	for _, n := range parseStorageNodes() {
		if !saved[n.ID] {
			nodes = append(nodes, n)
		}
	}
	return len(slices.DeleteFunc(nodes, StorageNode.Temporary)), rows.Err()
}
