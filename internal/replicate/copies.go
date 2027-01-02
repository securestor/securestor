package replicate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/google/uuid"
)

const (
	copyRemovalTimeout = 30 * time.Second
	treeRemovalTimeout = 10 * time.Minute
	// nodePause is how long a node that failed is not asked again, so that a
	// run over many files does not wait for the same dead node each time. It
	// is shorter than the first retry of a removal (a minute), which would
	// otherwise be turned away.
	nodePause = 40 * time.Second
)

// Copies removes what ReplicateStream left on a tenant's storage nodes.
type Copies struct {
	db *sql.DB

	mu     sync.Mutex
	paused map[string]time.Time // node ID -> when to ask it again
}

// NewCopies returns the remover over the nodes in replication_nodes.
func NewCopies(db *sql.DB) *Copies { return &Copies{db: db, paused: map[string]time.Time{}} }

// Remove deletes the copies of one stored file. artifactID, if set, is the
// artifact it belonged to: Helm charts have a second copy under that name. An
// error means a node may still hold a copy; missing copies are not an error.
func (c *Copies) Remove(ctx context.Context, tenantID, repositoryID uuid.UUID, storageID string, artifactID uuid.UUID) error {
	if repositoryID == uuid.Nil || !safeRelative(storageID) {
		return fmt.Errorf("remove copies: invalid content %q", storageID)
	}
	dir := path.Join(repositoryID.String(), storageID)
	// The file name repeats the storage ID, see BlobStorage.replicateArtifact
	files := []string{path.Join(dir, storageID)}
	local := []string{dir}
	if artifactID != uuid.Nil {
		chart := path.Join(repositoryID.String(), "helm", artifactID.String()+".tgz")
		files, local = append(files, chart), append(local, chart)
	}
	return c.onEveryNode(ctx, tenantID, copyRemovalTimeout, func(ctx context.Context, n StorageNode) error {
		if n.remote() {
			return n.deleteObjects(ctx, files)
		}
		return c.removeLocal(ctx, n, local)
	})
}

// RemoveRepositories deletes every copy of the given repositories' content.
func (c *Copies) RemoveRepositories(ctx context.Context, tenantID uuid.UUID, repositories ...uuid.UUID) error {
	for _, id := range repositories {
		if id == uuid.Nil {
			return errors.New("remove copies: no repository given")
		}
	}
	if len(repositories) == 0 {
		return nil
	}
	return c.onEveryNode(ctx, tenantID, treeRemovalTimeout, func(ctx context.Context, n StorageNode) error {
		if !n.remote() {
			dirs := make([]string, len(repositories))
			for i, id := range repositories {
				dirs[i] = id.String()
			}
			return c.removeLocal(ctx, n, dirs)
		}
		for _, id := range repositories {
			keys, err := n.listObjects(ctx, id.String()+"/")
			if err != nil {
				return err
			}
			if err := n.deleteObjects(ctx, keys); err != nil {
				return err
			}
		}
		return nil
	})
}

// onEveryNode runs fn for all nodes of the tenant at once, also for nodes that
// are switched off: they get no new copies but keep the old ones.
func (c *Copies) onEveryNode(ctx context.Context, tenantID uuid.UUID, timeout time.Duration, fn func(context.Context, StorageNode) error) error {
	nodes, err := queryNodes(ctx, c.db, tenantID.String(), false)
	if err != nil {
		return fmt.Errorf("load replication nodes: %w", err)
	}
	errs := make([]error, len(nodes))
	var wg sync.WaitGroup
	for i, n := range nodes {
		if n.NodeType == "gcs" || n.NodeType == "azure" {
			continue // never received a copy: replicateToNode refuses them
		}
		if n.Temporary() {
			continue // its copies went away with the pod
		}
		if c.isPaused(n.ID) {
			errs[i] = fmt.Errorf("node %s: not reachable a moment ago", n.NodeName)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			nctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if err := fn(nctx, n); err != nil {
				c.pause(n.ID)
				errs[i] = fmt.Errorf("node %s: %w", n.NodeName, err)
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (c *Copies) isPaused(nodeID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Before(c.paused[nodeID])
}

func (c *Copies) pause(nodeID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paused[nodeID] = time.Now().Add(nodePause)
}

// Queue has the removal of one stored file tried again later.
func (c *Copies) Queue(ctx context.Context, tenantID, repositoryID, storageID string) error {
	_, err := c.db.ExecContext(ctx, `
		INSERT INTO content_deletions (tenant_id, repository_id, storage_id, next_attempt_at)
		VALUES ($1, $2, $3, NOW() + INTERVAL '1 minute') ON CONFLICT (tenant_id, repository_id, storage_id) DO NOTHING`,
		tenantID, repositoryID, storageID)
	return err
}

// safeRelative accepts a storage ID that stays below its repository's folder.
func safeRelative(p string) bool {
	return p != "" && filepath.IsLocal(p) && path.Clean(p) == p && p != "." && !strings.Contains(p, `\`)
}

func (n StorageNode) remote() bool { return n.NodeType == "s3" || n.NodeType == "minio" }

// markerFile is written to a local node with its first copy. An unmounted disk
// leaves an empty folder behind, in which every copy would seem deleted.
const markerFile = ".securestor-node"

// removeLocal removes files or folders below a local node's path.
func (c *Copies) removeLocal(ctx context.Context, n StorageNode, paths []string) error {
	if !filepath.IsAbs(n.Path) {
		return fmt.Errorf("invalid node path %q", n.Path)
	}
	entries, err := os.ReadDir(n.Path)
	missing := errors.Is(err, fs.ErrNotExist)
	if err != nil && !missing {
		return err
	}
	if n.marked() {
		if _, err := os.Stat(filepath.Join(n.Path, markerFile)); err != nil {
			return fmt.Errorf("storage is not mounted at %s: %w", n.Path, err)
		}
	} else if missing || len(entries) == 0 {
		return nil // never used
	}
	for _, p := range paths {
		if !safeRelative(p) {
			return fmt.Errorf("invalid path %q", p)
		}
		if err := os.RemoveAll(filepath.Join(n.Path, filepath.FromSlash(p))); err != nil {
			return err
		}
	}
	return n.mark(ctx, c.db)
}

func (n StorageNode) marked() bool { return n.MarkedPath != "" && n.MarkedPath == n.Path }

// mark leaves the marker file on a local node that holds copies.
func (n StorageNode) mark(ctx context.Context, db *sql.DB) error {
	if db == nil || n.marked() {
		return nil
	}
	if err := os.WriteFile(filepath.Join(n.Path, markerFile), []byte("Written by SecureStor to tell whether this storage is mounted. Do not delete.\n"), 0600); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, `UPDATE replication_nodes SET marked_path = node_path WHERE id::text = $1 AND node_path = $2`, n.ID, n.Path)
	return err
}

func (n StorageNode) deleteObjects(ctx context.Context, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	client, err := (&ReplicationService{}).createS3Client(ctx, n)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if _, err := client.DeleteObject(ctx, &s3.DeleteObjectInput{
			Bucket: aws.String(n.S3Bucket), Key: aws.String(path.Join(n.S3PathPrefix, key)),
		}); err != nil { // S3 reports success for a missing key
			return fmt.Errorf("delete from S3: %w", err)
		}
	}
	return nil
}

// listObjects returns the keys under prefix, without the node's own prefix.
func (n StorageNode) listObjects(ctx context.Context, prefix string) ([]string, error) {
	client, err := (&ReplicationService{}).createS3Client(ctx, n)
	if err != nil {
		return nil, err
	}
	own := path.Join(n.S3PathPrefix, "x")
	own = strings.TrimSuffix(own, "x")
	var keys []string
	pages := s3.NewListObjectsV2Paginator(client, &s3.ListObjectsV2Input{Bucket: aws.String(n.S3Bucket), Prefix: aws.String(own + prefix)})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list S3 objects: %w", err)
		}
		for _, o := range page.Contents {
			keys = append(keys, strings.TrimPrefix(aws.ToString(o.Key), own))
		}
	}
	return keys, nil
}
