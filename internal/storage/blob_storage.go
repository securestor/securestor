package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/replicate"
)

// BlobStorage provides custom blob storage with erasure coding support
type BlobStorage struct {
	basePath            string
	shardRoots          []string // where shards go, round-robin by shard index
	erasureCoder        *ErasureCoder
	blockSize           int
	locks               blobLocks
	db                  *sql.DB
	copies              *replicate.Copies // removes blobs from the replication nodes; nil without a database
	replicationCallback func(tenantID, repositoryID, artifactID string)
	// objects, if set, holds every blob instead of the local erasure-coded
	// shards (object_blobs.go).
	objects ObjectStore
	router  Router // nil: everything is in this store
	// existing: see StorageConfig
	existing bool
}

// StorageConfig contains configuration for blob storage
type StorageConfig struct {
	BasePath     string // Root directory for storage (metadata, and shards when ShardPaths is empty)
	DataShards   int    // Number of data shards (k)
	ParityShards int    // Number of parity shards (m)
	// ShardPaths spreads each blob's shards over these directories, one per
	// disk or volume, so losing a disk loses only the shards on it.
	ShardPaths []string
	// BlockSize is the per-shard block size of a stripe (default 256 KiB).
	// Upload memory is (DataShards+ParityShards)*BlockSize per stream.
	BlockSize int
	// Objects, if set, stores blobs in S3, GCS or Azure instead of local
	// disk. BasePath is then used only for temporary files.
	Objects ObjectStore
	// Existing: BasePath is on a drive that can be missing. It is never
	// created, and without it every operation fails with ErrUnavailable.
	Existing bool
}

// BlobMetadata contains metadata about stored blobs
type BlobMetadata struct {
	ArtifactID     string         `json:"artifact_id"`
	OriginalSize   int            `json:"original_size"`
	TotalShards    int            `json:"total_shards"`
	DataShards     int            `json:"data_shards"`
	ParityShards   int            `json:"parity_shards"`
	Checksum       string         `json:"checksum"`
	UploadedAt     time.Time      `json:"uploaded_at"`
	ShardChecksums map[int]string `json:"shard_checksums"`
	// ShardRoots[i] is the directory root shard i was written under. Empty for
	// blobs written before shard placement existed (all under BasePath).
	ShardRoots []string `json:"shard_roots,omitempty"`
	// Format is FormatStriped for streamed blobs; 0 for blobs that were
	// erasure coded as a whole (read into memory, kept for compatibility).
	Format     int    `json:"format,omitempty"`
	BlockSize  int    `json:"block_size,omitempty"`
	Generation string `json:"generation,omitempty"`
}

// ShardInfo contains information about individual shards
type ShardInfo struct {
	Index    int    `json:"index"`
	Size     int    `json:"size"`
	Checksum string `json:"checksum"`
	Path     string `json:"path"`
}

// MaxTotalShards is the Reed-Solomon limit on data + parity shards.
const MaxTotalShards = 256

// ValidateErasureLayout checks a data+parity shard configuration.
func ValidateErasureLayout(dataShards, parityShards int) error {
	if dataShards < 1 {
		return fmt.Errorf("ERASURE_DATA_SHARDS must be at least 1 (got %d)", dataShards)
	}
	if parityShards < 1 {
		return fmt.Errorf("ERASURE_PARITY_SHARDS must be at least 1 (got %d)", parityShards)
	}
	if dataShards+parityShards > MaxTotalShards {
		return fmt.Errorf("data + parity shards must be at most %d (got %d+%d)", MaxTotalShards, dataShards, parityShards)
	}
	return nil
}

// LayoutInfo describes how blobs are spread, for startup logging.
type LayoutInfo struct {
	DataShards, ParityShards int
	Volumes                  []string
	// DiskFailuresTolerated is how many shard volumes can be lost at once
	// with every blob still readable.
	DiskFailuresTolerated int
	// SharedDevice lists shard paths on the same filesystem as an earlier one:
	// they fail together, so they add no protection.
	SharedDevice []string
	// ObjectStore names the object store holding the blobs, if any; the
	// erasure-coding fields do not apply then.
	ObjectStore string
}

// DiskFailuresTolerated returns how many of n volumes can fail at once when
// k+m shards are placed round-robin over them, with every blob still readable.
func DiskFailuresTolerated(dataShards, parityShards, volumes int) int {
	groups := make([]int, volumes)
	for v := range groups {
		groups[v] = v
	}
	return toleratedFailures(dataShards, parityShards, volumes, groups)
}

// toleratedFailures: volume v is on failure domain group[v]. It returns the
// largest d such that losing any d domains loses at most parityShards shards.
func toleratedFailures(dataShards, parityShards, volumes int, group []int) int {
	if volumes < 1 {
		return 0
	}
	perDomain := map[int]int{}
	for i := 0; i < dataShards+parityShards; i++ {
		perDomain[group[i%volumes]]++
	}
	counts := make([]int, 0, len(perDomain))
	for _, c := range perDomain {
		counts = append(counts, c)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(counts)))
	lost, d := 0, 0
	for _, c := range counts {
		if lost+c > parityShards {
			break
		}
		lost += c
		d++
	}
	if d >= len(counts) {
		d = len(counts) - 1 // losing every domain is never survivable
	}
	return d
}

// NewBlobStorage creates a new custom blob storage instance
func NewBlobStorage(config StorageConfig) (*BlobStorage, error) {
	// Validate base path
	if config.BasePath == "" {
		return nil, fmt.Errorf("base path is required")
	}
	if err := ValidateErasureLayout(config.DataShards, config.ParityShards); err != nil {
		return nil, err
	}

	// Create base directory if it doesn't exist
	if config.Existing {
		if _, err := os.Stat(config.BasePath); err != nil {
			return nil, notMounted(err)
		}
	} else if err := os.MkdirAll(config.BasePath, 0755); err != nil {
		return nil, fmt.Errorf("failed to create base directory: %w", err)
	}

	roots := []string{filepath.Clean(config.BasePath)}
	if len(config.ShardPaths) > 0 {
		roots = roots[:0]
		seen := map[string]bool{}
		for _, p := range config.ShardPaths {
			abs, err := filepath.Abs(p)
			if err != nil {
				return nil, fmt.Errorf("invalid shard path %q: %w", p, err)
			}
			if seen[abs] {
				return nil, fmt.Errorf("shard path %s is listed twice", abs)
			}
			seen[abs] = true
			if err := os.MkdirAll(abs, 0755); err != nil {
				return nil, fmt.Errorf("failed to create shard directory %s: %w", abs, err)
			}
			roots = append(roots, abs)
		}
	}

	// Initialize erasure coder
	erasureCoder, err := NewErasureCoder(config.DataShards, config.ParityShards)
	if err != nil {
		return nil, fmt.Errorf("failed to create erasure coder: %w", err)
	}

	blockSize := config.BlockSize
	if blockSize == 0 {
		blockSize = DefaultBlockSize
	}
	if blockSize < 64 || blockSize > 16<<20 || blockSize%64 != 0 {
		return nil, fmt.Errorf("block size must be a multiple of 64 between 64 B and 16 MiB, got %d", blockSize)
	}

	bs := &BlobStorage{
		basePath:     config.BasePath,
		shardRoots:   roots,
		erasureCoder: erasureCoder,
		blockSize:    blockSize,
		objects:      config.Objects,
		existing:     config.Existing,
	}

	// Create required subdirectories
	if !config.Existing {
		if err := bs.ensureDirectories(); err != nil {
			return nil, err
		}
	}

	return bs, nil
}

// Layout reports the shard placement and how many volume failures it survives.
func (bs *BlobStorage) Layout() LayoutInfo {
	if bs.objects != nil {
		return LayoutInfo{ObjectStore: bs.objects.String()}
	}
	info := LayoutInfo{
		DataShards:   bs.erasureCoder.dataShards,
		ParityShards: bs.erasureCoder.parityShards,
		Volumes:      append([]string(nil), bs.shardRoots...),
	}
	// Paths on the same filesystem fail together: group them by device
	group := make([]int, len(bs.shardRoots))
	domainOf := map[uint64]int{}
	for v, r := range bs.shardRoots {
		dev, ok := deviceID(r)
		if !ok {
			group[v] = -1 - v // unknown: assume its own device
			continue
		}
		if d, seen := domainOf[dev]; seen {
			group[v] = d
			info.SharedDevice = append(info.SharedDevice, r)
			continue
		}
		domainOf[dev] = v
		group[v] = v
	}
	info.DiskFailuresTolerated = toleratedFailures(info.DataShards, info.ParityShards, len(bs.shardRoots), group)
	return info
}

// SetReplicationCallback sets the function told about every stored blob (it
// can stream the blob with Open).
func (bs *BlobStorage) SetReplicationCallback(callback func(tenantID, repositoryID, artifactID string)) {
	bs.replicationCallback = callback
}

// SetDatabase sets the database connection used for replication.
func (bs *BlobStorage) SetDatabase(db *sql.DB) {
	bs.db = db
	bs.copies = nil
	if db != nil {
		bs.copies = replicate.NewCopies(db)
	}
}

// ensureDirectories creates required storage subdirectories
func (bs *BlobStorage) ensureDirectories() error {
	dirs := []string{
		filepath.Join(bs.basePath, "artifacts"),
		filepath.Join(bs.basePath, "metadata"),
		filepath.Join(bs.basePath, "temp"),
	}

	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
	}

	return nil
}

// calculateChecksum calculates SHA-256 checksum of data
func calculateChecksum(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// artifactDir returns {root}/{tenantID}/{repositoryID}/{artifactID}. Callers check the parts with
// validBlobKey; cleaning them as an absolute path keeps the result under root in any case.
func artifactDir(root, tenantID, repositoryID, artifactID string) string {
	return filepath.Join(root, filepath.Clean("/"+filepath.Join(tenantID, repositoryID, artifactID)))
}

// getArtifactPath returns the base path for an artifact
// Structure: {basePath}/{tenantID}/{repositoryID}/{artifactID}
func (bs *BlobStorage) getArtifactPath(tenantID, repositoryID, artifactID string) string {
	return artifactDir(bs.basePath, tenantID, repositoryID, artifactID)
}

// getMetadataPath returns the primary metadata file path for an artifact
func (bs *BlobStorage) getMetadataPath(tenantID, repositoryID, artifactID string) string {
	return filepath.Join(bs.getArtifactPath(tenantID, repositoryID, artifactID), "metadata.json")
}

// shardPath returns where shard i of a blob lives, using the roots recorded
// when it was written (older blobs: under the base path).
func (bs *BlobStorage) shardPath(meta *BlobMetadata, tenantID, repositoryID, artifactID string, i int) string {
	root := bs.basePath
	if meta != nil && i < len(meta.ShardRoots) && meta.ShardRoots[i] != "" {
		root = meta.ShardRoots[i]
	}
	dir := artifactDir(root, tenantID, repositoryID, artifactID)
	if meta != nil && meta.Format == FormatStriped {
		return filepath.Join(dir, fmt.Sprintf("shard-%d-%s.ec", i, meta.Generation))
	}
	return filepath.Join(dir, fmt.Sprintf("shard-%d.bin", i))
}

// metadataCopies lists every place a blob's metadata may be: the primary
// under the base path, then a copy beside the shards on each volume.
func (bs *BlobStorage) metadataCopies(roots []string, tenantID, repositoryID, artifactID string) []string {
	paths := []string{bs.getMetadataPath(tenantID, repositoryID, artifactID)}
	seen := map[string]bool{paths[0]: true}
	for _, r := range roots {
		p := filepath.Join(artifactDir(r, tenantID, repositoryID, artifactID), "metadata.json")
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	return paths
}

// readMetadata loads a blob's metadata, falling back to the copies on the
// shard volumes if the primary is lost. The caller holds the blob's lock.
func (bs *BlobStorage) readMetadata(tenantID, repositoryID, artifactID string) (*BlobMetadata, error) {
	var firstErr error
	for _, p := range bs.metadataCopies(bs.shardRoots, tenantID, repositoryID, artifactID) {
		raw, err := os.ReadFile(p)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		var metadata BlobMetadata
		if err := json.Unmarshal(raw, &metadata); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("failed to parse metadata: %w", err)
			}
			continue
		}
		return &metadata, nil
	}
	return nil, fmt.Errorf("failed to read metadata: %w", firstErr)
}

// UploadArtifact stores an artifact with erasure coding. It streams: see Put.
// size, if positive, must match the number of bytes read.
func (bs *BlobStorage) UploadArtifact(ctx context.Context, tenantID, repositoryID, artifactID string, reader io.Reader, size int64) error {
	res, err := bs.Put(ctx, tenantID, repositoryID, artifactID, reader)
	if err != nil {
		return err
	}
	if size > 0 && res.Size != size {
		bs.DeleteArtifact(ctx, tenantID, repositoryID, artifactID)
		return fmt.Errorf("short upload: expected %d bytes, got %d", size, res.Size)
	}
	return nil
}

// removeArtifactDirs removes a blob's directory under the base path and every given root.
func (bs *BlobStorage) removeArtifactDirs(roots []string, tenantID, repositoryID, artifactID string) error {
	var firstErr error
	seen := map[string]bool{}
	for _, r := range append([]string{bs.basePath}, roots...) {
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		if err := os.RemoveAll(artifactDir(r, tenantID, repositoryID, artifactID)); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// triggerReplication copies a newly stored blob to the replica nodes in the
// background. Replicas receive the stored bytes (ciphertext when encrypted).
func (bs *BlobStorage) triggerReplication(tenantID, repositoryID, artifactID string) {
	if !replicated(artifactID) {
		return
	}
	if bs.replicationCallback != nil {
		go bs.replicationCallback(tenantID, repositoryID, artifactID)
	} else if bs.db != nil {
		go bs.replicateArtifact(tenantID, repositoryID, artifactID, nil)
	}
}

// replicated reports whether a blob is copied to the replication nodes. Chunks
// of an unfinished upload ("<upload>/chunk-<n>") are not: the finished file is.
func replicated(artifactID string) bool { return !strings.Contains(artifactID, "/") }

// replicateArtifact copies a blob to the replication nodes, or to some of them.
// What fails is tried again by RetryNodeCopies.
func (bs *BlobStorage) replicateArtifact(tenantID, repositoryID, artifactID string, nodes []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	rs := replicate.InitReplicationServiceWithDB(bs.db, tenantID)
	rs.Only = nodes
	bucketName := fmt.Sprintf("%s/%s", repositoryID, artifactID)
	open := func() (io.ReadSeekCloser, error) {
		return bs.Open(ctx, tenantID, repositoryID, artifactID)
	}
	repository, err := uuid.Parse(repositoryID)
	if err != nil {
		slog.ErrorContext(ctx, "artifact not replicated: invalid repository", "component", "storage", "artifact_id", artifactID, "error", err)
		return
	}
	result, err := rs.ReplicateStream(ctx, repository, bucketName, artifactID, open)
	note := func(failed []string) {
		if bs.db == nil {
			return
		}
		nctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		tenant, perr := uuid.Parse(tenantID)
		if perr == nil {
			perr = replicate.NoteResult(nctx, bs.db, replicate.Waiting{TenantID: tenant, RepositoryID: repository, StorageID: artifactID}, failed)
		}
		if perr != nil {
			slog.ErrorContext(nctx, "copies that failed could not be recorded", "component", "storage", "artifact_id", artifactID, "error", perr)
		}
	}
	if errors.Is(err, replicate.ErrCopiesOff) {
		note(nil)
		return
	}
	if err != nil {
		slog.WarnContext(ctx, "artifact replication failed", "component", "storage", "artifact_id", artifactID, "error", err)
	} else {
		slog.InfoContext(ctx, "artifact replicated", "component", "storage",
			"artifact_id", artifactID, "replicas", result.ActualReplicas, "checksum", result.Checksum)
	}
	// Deleted while it was being copied: the copies must go too
	if _, err := bs.GetMetadata(ctx, tenantID, repositoryID, artifactID); errors.Is(err, fs.ErrNotExist) ||
		errors.Is(err, ErrBlobNotFound) || errors.Is(err, ErrObjectNotFound) {
		bs.removeCopies(tenantID, repositoryID, artifactID)
		note(nil)
		return
	}
	switch {
	case result != nil:
		if len(result.FailedNodes) == 0 && err != nil {
			result.FailedNodes = append(result.FailedNodes, nodes...) // the file could not be read
		}
		note(result.FailedNodes)
	case len(nodes) > 0:
		note(nodes)
	}
}

// RetryNodeCopies copies files to the nodes that did not get them, until ctx
// ends. One server at a time runs it.
func (bs *BlobStorage) RetryNodeCopies(ctx context.Context) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		if err := bs.retryNodeCopies(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "copying to storage nodes again failed", "component", "storage", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (bs *BlobStorage) retryNodeCopies(ctx context.Context) error {
	for ctx.Err() == nil {
		due, err := replicate.Due(ctx, bs.db, 20)
		if err != nil || len(due) == 0 {
			return err
		}
		var g errgroup.Group
		g.SetLimit(4)
		for _, w := range due {
			g.Go(func() error {
				bs.replicateArtifact(w.TenantID.String(), w.RepositoryID.String(), w.StorageID, w.Nodes)
				return nil
			})
		}
		_ = g.Wait()
	}
	return ctx.Err()
}

// DownloadArtifact returns a whole artifact in memory. Prefer Open, which
// streams; this is for small blobs (manifests, metadata documents).
func (bs *BlobStorage) DownloadArtifact(ctx context.Context, tenantID, repositoryID, artifactID string) ([]byte, error) {
	obj, err := bs.Open(ctx, tenantID, repositoryID, artifactID)
	if err != nil {
		return nil, err
	}
	defer obj.Close()
	data := make([]byte, 0, obj.Size())
	buf := bytes.NewBuffer(data)
	if _, err := io.Copy(buf, obj); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeLegacy reads a blob that was erasure coded as a whole (format 0).
// Missing shards and shards that fail their checksum are rebuilt from parity.
func (bs *BlobStorage) decodeLegacy(metadata *BlobMetadata, tenantID, repositoryID, artifactID string) ([]byte, error) {
	totalShards := metadata.TotalShards
	shards := make([][]byte, totalShards)
	shardsRead := 0
	for i := 0; i < totalShards; i++ {
		shardData, err := os.ReadFile(bs.shardPath(metadata, tenantID, repositoryID, artifactID, i))
		if err != nil {
			continue // missing (e.g. its volume is gone): reconstructed below
		}
		if expected, ok := metadata.ShardChecksums[i]; ok && calculateChecksum(shardData) != expected {
			slog.Warn("blob shard corrupt, reconstructing from parity", "component", "storage", "shard", i, "artifact_id", artifactID)
			continue
		}
		shards[i] = shardData
		shardsRead++
	}
	if shardsRead < metadata.DataShards {
		return nil, fmt.Errorf("insufficient shards: need at least %d, have %d", metadata.DataShards, shardsRead)
	}

	// Decode with the layout the blob was written with, so changing the
	// configured shard counts never makes existing artifacts unreadable.
	coder := bs.erasureCoder
	var err error
	if metadata.DataShards > 0 && (metadata.DataShards != coder.dataShards || metadata.ParityShards != coder.parityShards) {
		coder, err = NewErasureCoder(metadata.DataShards, metadata.ParityShards)
		if err != nil {
			return nil, fmt.Errorf("invalid shard layout in metadata: %w", err)
		}
	}
	data, err := coder.Decode(shards, metadata.OriginalSize)
	if err != nil {
		return nil, fmt.Errorf("failed to decode shards: %w", err)
	}
	if actual := calculateChecksum(data); actual != metadata.Checksum {
		return nil, fmt.Errorf("data checksum mismatch: expected %s, got %s", metadata.Checksum, actual)
	}
	return data, nil
}

// DeleteArtifact removes an artifact's shards (on every volume) and metadata,
// and in the background its copies on the replication nodes. Use
// DeleteCopies to know that those are gone.
func (bs *BlobStorage) DeleteArtifact(ctx context.Context, tenantID, repositoryID, artifactID string) error {
	if err := bs.deleteBlob(ctx, tenantID, repositoryID, artifactID); err != nil {
		return err
	}
	if bs.copies != nil && replicated(artifactID) {
		go bs.removeCopies(tenantID, repositoryID, artifactID)
	}
	return nil
}

func (bs *BlobStorage) deleteBlob(ctx context.Context, tenantID, repositoryID, artifactID string) error {
	if err := validBlobKey(tenantID, repositoryID, artifactID); err != nil {
		return err
	}
	if bs.router != nil {
		return bs.router.Delete(ctx, BlobKey{tenantID, repositoryID, artifactID})
	}
	return bs.deleteOwn(ctx, tenantID, repositoryID, artifactID)
}

func (bs *BlobStorage) deleteOwn(ctx context.Context, tenantID, repositoryID, artifactID string) error {
	if bs.objects != nil {
		if err := bs.objDelete(ctx, tenantID, repositoryID, artifactID); err != nil {
			return err
		}
		// Go on: a copy from before the move to the object store may be left
		// on local disk
	}
	unlock := bs.locks.acquire(blobKey(tenantID, repositoryID, artifactID), true)
	defer unlock()

	roots := append([]string(nil), bs.shardRoots...)
	if metadata, err := bs.readMetadata(tenantID, repositoryID, artifactID); err == nil {
		roots = append(roots, metadata.ShardRoots...)
	}
	if err := bs.removeArtifactDirs(roots, tenantID, repositoryID, artifactID); err != nil {
		return fmt.Errorf("failed to remove artifact directory: %w", err)
	}
	return nil
}

// GetMetadata retrieves metadata for an artifact
func (bs *BlobStorage) GetMetadata(ctx context.Context, tenantID, repositoryID, artifactID string) (*BlobMetadata, error) {
	if err := validBlobKey(tenantID, repositoryID, artifactID); err != nil {
		return nil, err
	}
	if bs.router != nil {
		return bs.router.Stat(ctx, BlobKey{tenantID, repositoryID, artifactID})
	}
	return bs.getMetadata(ctx, tenantID, repositoryID, artifactID)
}

func (bs *BlobStorage) getMetadata(ctx context.Context, tenantID, repositoryID, artifactID string) (*BlobMetadata, error) {
	if bs.objects != nil {
		m, err := bs.objReadMeta(ctx, objectPrefix(tenantID, repositoryID, artifactID))
		if err != nil {
			return nil, err
		}
		return bs.objBlobMetadata(artifactID, m), nil
	}
	unlock := bs.locks.acquire(blobKey(tenantID, repositoryID, artifactID), false)
	defer unlock()
	return bs.readMetadata(tenantID, repositoryID, artifactID)
}

// ListArtifacts lists the IDs of all stored artifacts, sorted and without duplicates.
// Current metadata sits at {basePath}/{tenant}/{repository}/{artifact}/metadata.json;
// the flat {basePath}/metadata/{artifact}.json of older stores is listed too.
func (bs *BlobStorage) ListArtifacts(ctx context.Context) ([]string, error) {
	if bs.objects != nil {
		return bs.objList(ctx)
	}

	seen := map[string]bool{}

	metadataDir := filepath.Join(bs.basePath, "metadata")
	entries, err := os.ReadDir(metadataDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read metadata directory: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" {
			seen[entry.Name()[:len(entry.Name())-5]] = true
		}
	}

	// WalkLocal accepts only UUID tenant and repository directories, so shard
	// folders under BasePath (ShardPaths) and other stray folders are skipped.
	err = bs.WalkLocal(ctx, func(k BlobKey) error {
		seen[k.ArtifactID] = true
		return nil
	})
	if err != nil {
		return nil, err
	}

	var artifactIDs []string
	for id := range seen {
		artifactIDs = append(artifactIDs, id)
	}
	sort.Strings(artifactIDs)
	return artifactIDs, nil
}

// VerifyIntegrity checks the integrity of all shards for an artifact. It
// returns the shards that are missing or corrupt.
func (bs *BlobStorage) VerifyIntegrity(ctx context.Context, tenantID, repositoryID, artifactID string) (bool, []int, error) {
	if err := validBlobKey(tenantID, repositoryID, artifactID); err != nil {
		return false, nil, err
	}
	if bs.router != nil {
		return bs.router.Verify(ctx, BlobKey{tenantID, repositoryID, artifactID})
	}
	return bs.verifyOwn(ctx, tenantID, repositoryID, artifactID)
}

func (bs *BlobStorage) verifyOwn(ctx context.Context, tenantID, repositoryID, artifactID string) (bool, []int, error) {
	if bs.objects != nil {
		// The store keeps its own redundancy; check that the bytes still
		// match the SHA-256 recorded at upload.
		obj, err := bs.objOpen(ctx, tenantID, repositoryID, artifactID)
		if err != nil {
			return false, nil, err
		}
		defer obj.Close()
		if _, err := io.Copy(io.Discard, obj); err != nil {
			return false, []int{0}, nil
		}
		return true, nil, nil
	}
	unlock := bs.locks.acquire(blobKey(tenantID, repositoryID, artifactID), false)
	defer unlock()

	metadata, err := bs.readMetadata(tenantID, repositoryID, artifactID)
	if err != nil {
		return false, nil, err
	}
	if metadata.Format == FormatStriped {
		bad := bs.verifyStriped(metadata, tenantID, repositoryID, artifactID)
		return len(bad) == 0, bad, nil
	}

	var corruptedShards []int
	for i := 0; i < metadata.TotalShards; i++ {
		shardData, err := os.ReadFile(bs.shardPath(metadata, tenantID, repositoryID, artifactID, i))
		if err != nil {
			corruptedShards = append(corruptedShards, i)
			continue
		}
		if expected, ok := metadata.ShardChecksums[i]; ok && calculateChecksum(shardData) != expected {
			corruptedShards = append(corruptedShards, i)
		}
	}
	return len(corruptedShards) == 0, corruptedShards, nil
}

// GetStorageStats returns storage statistics
// Note: Currently returns empty stats - needs refactor for hierarchical storage
func (bs *BlobStorage) GetStorageStats(ctx context.Context) (*StorageStats, error) {
	if bs.objects != nil {
		return bs.objStats(ctx)
	}

	stats := &StorageStats{
		ArtifactCount: 0,
		TotalSize:     0,
		ShardCount:    0,
	}

	// TODO: Implement traversal of tenant/repository/artifact hierarchy
	// to calculate statistics

	return stats, nil
}

// StorageStats contains storage statistics
type StorageStats struct {
	ArtifactCount int   `json:"artifact_count"`
	TotalSize     int64 `json:"total_size"`
	ShardCount    int   `json:"shard_count"`
}
