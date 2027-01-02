package replicate

import (
	"bytes"
	"context"
	"crypto/md5"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/config"
)

// ReplicationService handles 3-way synchronous replication
type ReplicationService struct {
	storageNodes []StorageNode
	mutex        sync.RWMutex
	healthStatus map[string]NodeHealth
	db           *sql.DB
	tenantID     string // Current tenant context
	// Only, if set, are the IDs of the nodes that files are copied to: for a
	// second attempt.
	Only []string
}

// StorageNode represents a single storage node
type StorageNode struct {
	ID           string
	NodeName     string
	Path         string
	Priority     int
	NodeType     string // 'local', 's3', 'minio', 'gcs', 'azure'
	S3Endpoint   string
	S3Region     string
	S3Bucket     string
	S3AccessKey  string
	S3SecretKey  string
	S3UseSSL     bool
	S3PathPrefix string
	MarkedPath   string // see markerFile
}

// NodeHealth tracks node health status
type NodeHealth struct {
	IsHealthy     bool
	LastCheck     time.Time
	FailureCount  int
	AvailableSize int64
}

// ReplicationResult contains result of replication operation
type ReplicationResult struct {
	Success          bool
	ReplicatedNodes  []string
	FailedNodes      []string
	Checksum         string
	ReplicationTime  time.Duration
	RequiredReplicas int
	ActualReplicas   int
}

// NewNodeMonitor returns a replication service over the storage nodes named
// in REPLICATION_BUCKETS. It holds node
// health for the health checker; call RunHealthChecks to keep it current.
func NewNodeMonitor() *ReplicationService {
	config.LoadEnvOnce()
	nodes := parseStorageNodes()
	rs := &ReplicationService{
		storageNodes: nodes,
		healthStatus: make(map[string]NodeHealth),
	}
	for _, node := range nodes {
		rs.healthStatus[node.ID] = NodeHealth{IsHealthy: true, LastCheck: time.Now()}
	}
	slog.Info("replication node monitor started", "component", "replication", "node_count", len(nodes))
	return rs
}

// InitReplicationServiceWithDB initializes replication service with database support
func InitReplicationServiceWithDB(db *sql.DB, tenantID string) *ReplicationService {
	rs := &ReplicationService{
		mutex:        sync.RWMutex{},
		healthStatus: make(map[string]NodeHealth),
		db:           db,
		tenantID:     tenantID,
	}

	// Load nodes from database
	if err := rs.loadNodesFromDB(); err != nil {
		slog.Error("replication nodes load failed", "component", "replication", "error", err)
	}

	return rs
}

// parseStorageNodes returns the nodes named in REPLICATION_BUCKETS. Without it
// there are none: folders next to the files would cost space and be lost with them.
func parseStorageNodes() []StorageNode {
	bucketsEnv := config.GetEnvWithFallback("REPLICATION_BUCKETS", "")
	paths := filepath.SplitList(bucketsEnv)
	nodes := make([]StorageNode, 0, len(paths))

	for i, path := range paths {
		nodes = append(nodes, StorageNode{
			ID:       fmt.Sprintf("node%d", i+1),
			Path:     path,
			Priority: i + 1,
		})
	}

	return nodes
}

// loadNodesFromDB loads the tenant's active nodes. None is a valid choice.
func (rs *ReplicationService) loadNodesFromDB() error {
	rs.storageNodes = nil
	if rs.db == nil {
		rs.storageNodes = parseStorageNodes()
		return nil
	}

	nodes, err := queryNodes(context.Background(), rs.db, rs.tenantID, true)
	if err != nil {
		return err
	}
	nodes = slices.DeleteFunc(nodes, StorageNode.Temporary)

	rs.storageNodes = nodes
	slog.Debug("replication nodes loaded", "component", "replication", "node_count", len(nodes))

	// Initialize health status
	for _, node := range nodes {
		rs.healthStatus[node.ID] = NodeHealth{
			IsHealthy:    true,
			LastCheck:    time.Now(),
			FailureCount: 0,
		}
	}
	return nil
}

// queryNodes returns a tenant's storage nodes, best priority first.
func queryNodes(ctx context.Context, db *sql.DB, tenantID string, activeOnly bool) ([]StorageNode, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT id, node_name, node_path, priority, COALESCE(NULLIF(node_type, ''), 'local'),
		       COALESCE(s3_endpoint, ''), COALESCE(s3_region, ''), COALESCE(s3_bucket, ''),
		       COALESCE(s3_access_key, ''), COALESCE(s3_secret_key, ''),
		       COALESCE(s3_use_ssl, false), COALESCE(s3_path_prefix, ''), COALESCE(marked_path, '')
		FROM replication_nodes
		WHERE tenant_id = $1 AND (is_active OR NOT $2)
		ORDER BY priority ASC`, tenantID, activeOnly)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []StorageNode
	for rows.Next() {
		var n StorageNode
		if err := rows.Scan(&n.ID, &n.NodeName, &n.Path, &n.Priority, &n.NodeType,
			&n.S3Endpoint, &n.S3Region, &n.S3Bucket, &n.S3AccessKey, &n.S3SecretKey,
			&n.S3UseSSL, &n.S3PathPrefix, &n.MarkedPath); err != nil {
			return nil, err
		}
		if n.S3SecretKey, err = openSecret(n.S3SecretKey); err != nil {
			// The node stays listed; its copies fail and are reported as such
			slog.ErrorContext(ctx, "cannot read a storage node's secret key; enter it again in the replication settings",
				"component", "replication", "node", n.NodeName, "error", err)
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// registerNodeSQL adds a local storage node unless the tenant already has one
// of that name. It names only columns of replication_nodes (base table plus
// migration 017); the former query also set "status" and "description",
// which the table never had, so every registration failed.
const registerNodeSQL = `
	INSERT INTO replication_nodes (
		tenant_id, node_name, node_path, priority, node_type,
		is_active, is_healthy, health_status, created_at, updated_at
	) VALUES ($1, $2, $3, $4, 'local', true, true, 'unknown', NOW(), NOW())
	ON CONFLICT (tenant_id, node_name) DO NOTHING`

// autoRegisterNodesFromEnv automatically registers storage nodes from REPLICATION_BUCKETS if they don't exist
func (rs *ReplicationService) autoRegisterNodesFromEnv() error {
	if rs.db == nil {
		return fmt.Errorf("database connection required for auto-registration")
	}

	// Parse nodes from environment
	envNodes := parseStorageNodes()
	if len(envNodes) == 0 {
		return nil
	}

	slog.Info("auto-registering storage nodes from REPLICATION_BUCKETS", "component", "replication", "node_count", len(envNodes))

	for _, envNode := range envNodes {
		// Idempotent: nodes already registered (by an earlier upload, another
		// replica or an administrator) are left as they are.
		res, err := rs.db.Exec(registerNodeSQL, rs.tenantID, envNode.ID, envNode.Path, envNode.Priority)
		if err != nil {
			slog.Error("replication node registration failed", "component", "replication", "node_id", envNode.ID, "error", err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			slog.Info("replication node auto-registered", "component", "replication",
				"node_id", envNode.ID, "path", envNode.Path, "priority", envNode.Priority)
		}
	}

	return nil
}

// ReplicateFile performs 3-way synchronous replication of an in-memory file.
func (rs *ReplicationService) ReplicateFile(ctx context.Context, repositoryID uuid.UUID, bucketName, filename string, fileBytes []byte) (*ReplicationResult, error) {
	return rs.ReplicateStream(ctx, repositoryID, bucketName, filename, func() (io.ReadSeekCloser, error) {
		return nopSeekCloser{bytes.NewReader(fileBytes)}, nil
	})
}

type nopSeekCloser struct{ io.ReadSeeker }

func (nopSeekCloser) Close() error { return nil }

// ReplicateStream replicates a file to every storage node without holding it
// in memory: open is called once per node (and once for the checksum) and
// must return a fresh reader positioned at the start each time.
//
// repositoryID is the repository the file belongs to, uuid.Nil for a file
// without one. This is the only way files get to the nodes, so the settings of
// the tenant and the repository are checked here: ErrCopiesOff means that they
// want no copy, or that there is no node to copy to.
func (rs *ReplicationService) ReplicateStream(ctx context.Context, repositoryID uuid.UUID, bucketName, filename string, open func() (io.ReadSeekCloser, error)) (*ReplicationResult, error) {
	if rs.db != nil {
		tenantID, err := uuid.Parse(rs.tenantID)
		if err != nil {
			return nil, fmt.Errorf("copy a file: invalid tenant: %w", err)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, maxCopyTime) // or the caller's, if sooner
		defer cancel()
		end, err := rs.begin(ctx, tenantID, repositoryID)
		if err != nil {
			return nil, err
		}
		defer end()
	}
	// Auto-register nodes from environment if DB is available
	if rs.db != nil {
		rs.autoRegisterNodesFromEnv()
		if err := rs.loadNodesFromDB(); err != nil {
			return nil, fmt.Errorf("load storage nodes: %w", err)
		}
		if len(rs.Only) > 0 {
			rs.storageNodes = slices.DeleteFunc(rs.storageNodes, func(n StorageNode) bool { return !slices.Contains(rs.Only, n.ID) })
		}
	}
	if len(rs.storageNodes) == 0 {
		return nil, ErrCopiesOff
	}
	start := time.Now()
	result := &ReplicationResult{
		ReplicatedNodes:  []string{},
		FailedNodes:      []string{},
		RequiredReplicas: min(2, len(rs.storageNodes)), // one node is a valid choice
	}

	src, err := open()
	if err != nil {
		return result, fmt.Errorf("open source: %w", err)
	}
	hash := md5.New()
	_, err = io.Copy(hash, src)
	src.Close()
	if err != nil {
		return result, fmt.Errorf("read source: %w", err)
	}
	result.Checksum = fmt.Sprintf("%x", hash.Sum(nil))

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, node := range rs.storageNodes {
		wg.Add(1)
		go func(n StorageNode) {
			defer wg.Done()
			err := func() error {
				r, err := open()
				if err != nil {
					return err
				}
				defer r.Close()
				return rs.replicateToNode(ctx, n, bucketName, filename, r)
			}()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				slog.WarnContext(ctx, "replication to node failed", "component", "replication", "node_id", n.ID, "error", err)
				result.FailedNodes = append(result.FailedNodes, n.ID)
				rs.recordNodeFailure(n.ID)
			} else {
				result.ReplicatedNodes = append(result.ReplicatedNodes, n.ID)
				result.ActualReplicas++
				rs.recordNodeSuccess(n.ID)
			}
		}(node)
	}
	wg.Wait()

	if result.ActualReplicas < result.RequiredReplicas {
		result.Success = false
		return result, fmt.Errorf("insufficient replicas: got %d, need %d", result.ActualReplicas, result.RequiredReplicas)
	}
	result.Success = true
	result.ReplicationTime = time.Since(start)
	return result, nil
}

func (rs *ReplicationService) replicateToNode(ctx context.Context, node StorageNode, bucketName, filename string, r io.ReadSeeker) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	// Both come from the names that clients give to files
	if !filepath.IsLocal(bucketName) || !filepath.IsLocal(filename) {
		return fmt.Errorf("invalid name for a copy: %q in %q", filename, bucketName)
	}

	switch node.NodeType {
	case "s3", "minio":
		return rs.replicateToS3(ctx, node, bucketName, filename, r)
	case "local", "":
		if err := rs.replicateToLocal(ctx, node, bucketName, filename, r); err != nil {
			return err
		}
		return node.mark(ctx, rs.db)
	default:
		return fmt.Errorf("unsupported node type: %s", node.NodeType)
	}
}

func (rs *ReplicationService) replicateToLocal(ctx context.Context, node StorageNode, bucketName, filename string, r io.Reader) error {
	replicaPath := filepath.Join(node.Path, bucketName)
	fullPath := filepath.Join(replicaPath, filename)
	if err := makeFolder(replicaPath, filepath.Dir(fullPath)); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}
	tempPath := fullPath + ".tmp"

	file, err := os.Create(tempPath)
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}

	if _, err := io.Copy(file, limitedReader{ctx, r}); err != nil {
		file.Close()
		os.Remove(tempPath)
		return fmt.Errorf("failed to write file: %w", err)
	}

	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(tempPath)
		return fmt.Errorf("failed to sync file: %w", err)
	}

	file.Close()

	if err := os.Rename(tempPath, fullPath); err != nil {
		os.Remove(tempPath)
		return fmt.Errorf("failed to rename file: %w", err)
	}

	return nil
}

// makeFolder creates dir, which is root or below it. Earlier versions copied the version list of an
// npm package to the name that is now the folder of its files. Such a file below root is replaced.
func makeFolder(root, dir string) error {
	err := os.MkdirAll(dir, 0700)
	if !errors.Is(err, syscall.ENOTDIR) {
		return err
	}
	for p := dir; len(p) > len(root); p = filepath.Dir(p) {
		if info, statErr := os.Lstat(p); statErr == nil && info.Mode().IsRegular() {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.MkdirAll(dir, 0700)
		}
	}
	return err
}

func (rs *ReplicationService) replicateToS3(ctx context.Context, node StorageNode, bucketName, filename string, r io.ReadSeeker) error {
	client, err := rs.createS3Client(ctx, node)
	if err != nil {
		return fmt.Errorf("failed to create S3 client: %w", err)
	}

	// Build S3 key (path)
	key := filename
	if node.S3PathPrefix != "" {
		key = filepath.Join(node.S3PathPrefix, bucketName, filename)
	} else {
		key = filepath.Join(bucketName, filename)
	}

	size, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if ra, ok := r.(io.ReaderAt); ok && size > multipartThreshold {
		err = putMultipart(ctx, client, node.S3Bucket, key, ra, size)
	} else {
		// A seekable body is streamed, not buffered (single PUT: up to 5 GiB)
		_, err = client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:        aws.String(node.S3Bucket),
			Key:           aws.String(key),
			Body:          r,
			ContentLength: aws.Int64(size),
		})
	}

	if err != nil {
		return fmt.Errorf("failed to upload to S3: %w", err)
	}

	slog.DebugContext(ctx, "replicated to s3", "component", "replication", "bucket", node.S3Bucket, "key", key, "bytes", size)
	return nil
}

// Objects above multipartThreshold go up in parts of multipartPartSize, each
// read straight from the source: S3 caps a single PUT at 5 GiB.
const (
	multipartThreshold = 256 << 20
	multipartPartSize  = 128 << 20
)

func putMultipart(ctx context.Context, client *s3.Client, bucket, key string, src io.ReaderAt, size int64) error {
	up, err := client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String(key)})
	if err != nil {
		return err
	}
	abort := func() {
		client.AbortMultipartUpload(context.Background(), &s3.AbortMultipartUploadInput{Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId})
	}
	var parts []s3types.CompletedPart
	for off, num := int64(0), int32(1); off < size; off, num = off+multipartPartSize, num+1 {
		n := min(int64(multipartPartSize), size-off)
		out, err := client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId,
			PartNumber: aws.Int32(num), Body: io.NewSectionReader(src, off, n), ContentLength: aws.Int64(n),
		})
		if err != nil {
			abort()
			return fmt.Errorf("upload part %d: %w", num, err)
		}
		parts = append(parts, s3types.CompletedPart{ETag: out.ETag, PartNumber: aws.Int32(num)})
	}
	if _, err := client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(key), UploadId: up.UploadId,
		MultipartUpload: &s3types.CompletedMultipartUpload{Parts: parts},
	}); err != nil {
		abort()
		return err
	}
	return nil
}

// createS3Client creates an S3 client for the given node
func (rs *ReplicationService) createS3Client(ctx context.Context, node StorageNode) (*s3.Client, error) {
	// Create custom endpoint resolver for MinIO/S3-compatible storage
	customResolver := aws.EndpointResolverWithOptionsFunc(func(service, region string, options ...interface{}) (aws.Endpoint, error) {
		if node.S3Endpoint != "" {
			return aws.Endpoint{
				URL:               node.S3Endpoint,
				HostnameImmutable: true,
				Source:            aws.EndpointSourceCustom,
			}, nil
		}
		return aws.Endpoint{}, &aws.EndpointNotFoundError{}
	})

	// Build AWS config
	var cfg aws.Config
	var err error

	if node.S3AccessKey != "" && node.S3SecretKey != "" {
		// Use provided credentials
		cfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(node.S3Region),
			awsconfig.WithEndpointResolverWithOptions(customResolver),
			awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
				node.S3AccessKey,
				node.S3SecretKey,
				"",
			)),
		)
	} else {
		// Use default credentials (IAM role, env vars, etc.)
		cfg, err = awsconfig.LoadDefaultConfig(ctx,
			awsconfig.WithRegion(node.S3Region),
			awsconfig.WithEndpointResolverWithOptions(customResolver),
		)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// Create S3 client with path-style addressing for MinIO compatibility
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.UsePathStyle = true                                                     // Required for MinIO
		o.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired // many other stores refuse the SDK's extra checksums
		o.ResponseChecksumValidation = aws.ResponseChecksumValidationWhenRequired
	})

	return client, nil
}

// ReadFile reads from the fastest healthy node
func (rs *ReplicationService) ReadFile(ctx context.Context, bucketName, filename string) ([]byte, error) {
	// Sort nodes by health and priority
	rs.mutex.RLock()
	healthyNodes := make([]StorageNode, 0)
	for _, node := range rs.storageNodes {
		if health, ok := rs.healthStatus[node.ID]; ok && health.IsHealthy {
			healthyNodes = append(healthyNodes, node)
		}
	}
	rs.mutex.RUnlock()

	if len(healthyNodes) == 0 {
		return nil, fmt.Errorf("no healthy nodes available")
	}

	// Try to read from each healthy node
	for _, node := range healthyNodes {
		filePath := filepath.Join(node.Path, bucketName, filename)

		data, err := os.ReadFile(filePath)
		if err == nil {
			return data, nil
		}

		slog.DebugContext(ctx, "replica read failed, trying next node", "component", "replication", "node_id", node.ID, "error", err)
	}

	return nil, fmt.Errorf("could not read file from any node")
}

// VerifyReplication checks data consistency across replicas
func (rs *ReplicationService) VerifyReplication(bucketName, filename string) (*ReplicationResult, error) {
	result := &ReplicationResult{
		ReplicatedNodes: []string{},
		FailedNodes:     []string{},
	}

	checksums := make(map[string]string)

	// Calculate checksum on each node
	for _, node := range rs.storageNodes {
		filePath := filepath.Join(node.Path, bucketName, filename)

		data, err := os.ReadFile(filePath)
		if err != nil {
			result.FailedNodes = append(result.FailedNodes, node.ID)
			continue
		}

		hash := md5.Sum(data)
		checksum := fmt.Sprintf("%x", hash)
		checksums[node.ID] = checksum
		result.ReplicatedNodes = append(result.ReplicatedNodes, node.ID)
	}

	// Verify all checksums match
	if len(checksums) == 0 {
		result.Success = false
		return result, fmt.Errorf("no replicas found")
	}

	firstChecksum := ""
	for _, checksum := range checksums {
		if firstChecksum == "" {
			firstChecksum = checksum
			result.Checksum = checksum
		} else if checksum != firstChecksum {
			result.Success = false
			return result, fmt.Errorf("checksum mismatch detected")
		}
	}

	result.Success = true
	result.ActualReplicas = len(result.ReplicatedNodes)

	return result, nil
}

// RunHealthChecks checks every node every 30 seconds until ctx ends.
func (rs *ReplicationService) RunHealthChecks(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for _, node := range rs.storageNodes {
			go rs.checkNodeHealth(node)
		}
	}
}

// checkNodeHealth verifies a node is accessible and has space
func (rs *ReplicationService) checkNodeHealth(node StorageNode) {
	// Check if path exists and is writable
	testFile := filepath.Join(node.Path, ".health_check")

	err := os.WriteFile(testFile, []byte("health_check"), 0600)
	if err != nil {
		rs.recordNodeFailure(node.ID)
		return
	}

	os.Remove(testFile)

	// Check available space
	var stat os.FileInfo
	if stat, err = os.Stat(node.Path); err != nil || !stat.IsDir() {
		rs.recordNodeFailure(node.ID)
		return
	}

	rs.recordNodeSuccess(node.ID)
}

// recordNodeSuccess records successful health check
func (rs *ReplicationService) recordNodeSuccess(nodeID string) {
	rs.mutex.Lock()
	defer rs.mutex.Unlock()

	health := rs.healthStatus[nodeID]
	health.IsHealthy = true
	health.LastCheck = time.Now()
	health.FailureCount = 0
	rs.healthStatus[nodeID] = health
}

// recordNodeFailure records failed health check
func (rs *ReplicationService) recordNodeFailure(nodeID string) {
	rs.mutex.Lock()
	defer rs.mutex.Unlock()

	health := rs.healthStatus[nodeID]
	health.FailureCount++

	// Mark unhealthy after 3 consecutive failures
	if health.FailureCount >= 3 {
		health.IsHealthy = false
	}

	health.LastCheck = time.Now()
	rs.healthStatus[nodeID] = health
}

// GetHealthStatus returns health status of all nodes
func (rs *ReplicationService) GetHealthStatus() map[string]NodeHealth {
	rs.mutex.RLock()
	defer rs.mutex.RUnlock()

	// Return a copy
	status := make(map[string]NodeHealth)
	for k, v := range rs.healthStatus {
		status[k] = v
	}

	return status
}
