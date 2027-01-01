package repository

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// ErrCacheScanInProgress means a scan is already running for the cached
// artifact, so another one was not queued.
var ErrCacheScanInProgress = errors.New("cache scan already in progress")

// CacheRepository reads and maintains the cached_artifacts tracking table and
// the scan bookkeeping of cached items. Every method is scoped to one tenant.
type CacheRepository struct {
	db *sql.DB
}

func NewCacheRepository(db *sql.DB) *CacheRepository {
	return &CacheRepository{db: db}
}

// CachedArtifactStats summarises a tenant's tracked cache items.
type CachedArtifactStats struct {
	TotalItems       int
	TotalSizeBytes   int64
	PackageItems     int // items that are packages, not indexes, metadata or layers
	PendingScans     int // scannable items waiting for a scan
	ScanningItems    int
	ScannedItems     int // completed or quarantined
	FailedScans      int
	NotScannable     int // items no scanner reads
	QuarantinedItems int
	AvgHitCount      float64
}

// Stats summarises the tenant's cached_artifacts rows.
func (r *CacheRepository) Stats(ctx context.Context, tenantID uuid.UUID) (CachedArtifactStats, error) {
	var s CachedArtifactStats
	err := r.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*) as total_items,
			COALESCE(SUM(size_bytes), 0) as total_size_bytes,
			COUNT(*) FILTER (WHERE content_kind = 'package') as package_items,
			COUNT(*) FILTER (WHERE scan_status IS NULL OR scan_status IN ('pending', 'queued')) as pending_scans,
			COUNT(*) FILTER (WHERE scan_status = 'scanning') as scanning_items,
			COUNT(*) FILTER (WHERE scan_status IN ('completed', 'quarantined')) as scanned_items,
			COUNT(*) FILTER (WHERE scan_status = 'failed') as failed_scans,
			COUNT(*) FILTER (WHERE scan_status = 'not_applicable') as not_scannable,
			COUNT(*) FILTER (WHERE is_quarantined = true) as quarantined_items,
			COALESCE(AVG(hit_count), 0) as avg_hit_count
		FROM cached_artifacts
		WHERE tenant_id = $1
	`, tenantID).Scan(
		&s.TotalItems, &s.TotalSizeBytes, &s.PackageItems,
		&s.PendingScans, &s.ScanningItems, &s.ScannedItems, &s.FailedScans, &s.NotScannable,
		&s.QuarantinedItems, &s.AvgHitCount,
	)
	if err != nil {
		return CachedArtifactStats{}, fmt.Errorf("cache stats: %w", err)
	}
	return s, nil
}

// CachedArtifactFilter selects and orders a page of cached items.
type CachedArtifactFilter struct {
	Type   string // artifact_type; "" or "all" for every type
	Kind   string // content_kind (package, metadata, layer); "" or "all" for every kind
	Search string // substring of artifact_path or artifact_name
	Sort   string // one of cachedArtifactSortColumns; anything else means last_accessed
	Order  string // asc or desc; anything else means desc
	Limit  int
	Offset int
}

// cachedArtifactSortColumns are the columns a list may be ordered by. Sort
// and Order are spliced into SQL, so only these values ever reach it.
var cachedArtifactSortColumns = map[string]bool{
	"last_accessed": true,
	"created_at":    true,
	"size_bytes":    true,
	"hit_count":     true,
	"artifact_name": true,
}

// Normalized returns f with Sort and Order replaced by their defaults when
// they are not allowed values.
func (f CachedArtifactFilter) Normalized() CachedArtifactFilter {
	if !cachedArtifactSortColumns[f.Sort] {
		f.Sort = "last_accessed"
	}
	if f.Order != "asc" && f.Order != "desc" {
		f.Order = "desc"
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	return f
}

// CachedArtifact is one tracked cache item. Nullable columns read as their
// zero value, except the times and metadata, which are nil when unset.
type CachedArtifact struct {
	ID              string
	ArtifactPath    string
	ArtifactType    string
	ArtifactName    string
	ArtifactVersion string
	CacheLevel      string
	CacheKey        string
	SizeBytes       int64
	Checksum        string
	HitCount        int
	LastAccessed    *time.Time
	CreatedAt       *time.Time
	ExpiryAt        *time.Time
	ScanStatus      string
	ContentKind     string
	Metadata        *string
}

// buildCachedArtifactListQuery returns the page query, the count query and
// the arguments of the count query; the page query takes two more arguments,
// limit and offset.
func buildCachedArtifactListQuery(tenantID uuid.UUID, f CachedArtifactFilter) (listSQL, countSQL string, args []interface{}) {
	f = f.Normalized()
	where := " WHERE tenant_id = $1"
	args = []interface{}{tenantID}
	if f.Type != "" && f.Type != "all" {
		args = append(args, f.Type)
		where += fmt.Sprintf(" AND artifact_type = $%d", len(args))
	}
	if f.Kind == "package" || f.Kind == "metadata" || f.Kind == "layer" {
		args = append(args, f.Kind)
		where += fmt.Sprintf(" AND content_kind = $%d", len(args))
	}
	if f.Search != "" {
		args = append(args, "%"+f.Search+"%")
		where += fmt.Sprintf(" AND (artifact_path ILIKE $%d OR artifact_name ILIKE $%d)", len(args), len(args))
	}
	listSQL = `
		SELECT
			id, artifact_path, artifact_type, artifact_name, artifact_version,
			cache_level, cache_key, size_bytes, checksum, hit_count,
			last_accessed, created_at, expiry_at, scan_status, content_kind, metadata
		FROM cached_artifacts` + where +
		fmt.Sprintf(" ORDER BY %s %s LIMIT $%d OFFSET $%d", f.Sort, f.Order, len(args)+1, len(args)+2)
	countSQL = `SELECT COUNT(*) FROM cached_artifacts` + where
	return listSQL, countSQL, args
}

// List returns one page of the tenant's cached items and the number of items
// matching the filter.
func (r *CacheRepository) List(ctx context.Context, tenantID uuid.UUID, f CachedArtifactFilter) ([]CachedArtifact, int, error) {
	f = f.Normalized()
	listSQL, countSQL, args := buildCachedArtifactListQuery(tenantID, f)

	var total int
	if err := r.db.QueryRowContext(ctx, countSQL, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count cached artifacts: %w", err)
	}

	rows, err := r.db.QueryContext(ctx, listSQL, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list cached artifacts: %w", err)
	}
	defer rows.Close()

	items := []CachedArtifact{}
	for rows.Next() {
		var (
			a                                   CachedArtifact
			name, version, checksum, scanStatus sql.NullString
			metadata                            sql.NullString
			hitCount                            sql.NullInt64
			lastAccessed, createdAt, expiryAt   sql.NullTime
		)
		if err := rows.Scan(
			&a.ID, &a.ArtifactPath, &a.ArtifactType, &name, &version,
			&a.CacheLevel, &a.CacheKey, &a.SizeBytes, &checksum, &hitCount,
			&lastAccessed, &createdAt, &expiryAt, &scanStatus, &a.ContentKind, &metadata,
		); err != nil {
			return nil, 0, fmt.Errorf("scan cached artifact: %w", err)
		}
		a.ArtifactName, a.ArtifactVersion = name.String, version.String
		a.Checksum, a.ScanStatus = checksum.String, scanStatus.String
		a.HitCount = int(hitCount.Int64)
		a.LastAccessed = cacheNullTime(lastAccessed)
		a.CreatedAt = cacheNullTime(createdAt)
		a.ExpiryAt = cacheNullTime(expiryAt)
		if metadata.Valid {
			a.Metadata = &metadata.String
		}
		items = append(items, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list cached artifacts: %w", err)
	}
	return items, total, nil
}

func cacheNullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	return &t.Time
}

// CacheScanTarget is what scanning, downloading or deleting a cached item
// needs to know about it.
type CacheScanTarget struct {
	ID            uuid.UUID
	TenantID      uuid.UUID
	ArtifactID    *uuid.UUID // the stored artifact the cache item is a copy of, if any
	ArtifactPath  string
	ArtifactType  string
	CacheLevel    string
	CacheKey      string // the proxy cache key, "<type>:<path>[#variant]"
	Checksum      string
	ScanStatus    string
	IsQuarantined bool
	Repositories  []uuid.UUID // the remote repositories it was fetched for
}

// GetScanTarget loads a cached item of the tenant, or ErrNotFound.
func (r *CacheRepository) GetScanTarget(ctx context.Context, tenantID, id uuid.UUID) (CacheScanTarget, error) {
	var (
		t                    CacheScanTarget
		checksum, scanStatus sql.NullString
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT id, artifact_id, artifact_path, artifact_type, cache_level, cache_key, checksum, scan_status,
		       COALESCE(is_quarantined, false), tenant_id,
		       ARRAY(SELECT r.repository_id::text FROM cached_artifact_repositories r WHERE r.cached_artifact_id = id AND r.tenant_id = $2)
		FROM cached_artifacts
		WHERE id = $1 AND tenant_id = $2
	`, id, tenantID).Scan(&t.ID, &t.ArtifactID, &t.ArtifactPath, &t.ArtifactType, &t.CacheLevel, &t.CacheKey,
		&checksum, &scanStatus, &t.IsQuarantined, &t.TenantID, pq.Array(&t.Repositories))
	if errors.Is(err, sql.ErrNoRows) {
		return CacheScanTarget{}, ErrNotFound
	}
	if err != nil {
		return CacheScanTarget{}, fmt.Errorf("get cached artifact: %w", err)
	}
	t.Checksum, t.ScanStatus = checksum.String, scanStatus.String
	return t, nil
}

// QueueScan records a manual scan request for the cached item and marks the
// item as scanning, in one transaction. It returns ErrCacheScanInProgress
// when the item is already being scanned and ErrNotFound when the item is
// not the tenant's.
func (r *CacheRepository) QueueScan(ctx context.Context, t CacheScanTarget, priority int) (uuid.UUID, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, fmt.Errorf("queue cache scan: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE cached_artifacts
		SET scan_status = 'scanning',
		    metadata = jsonb_set(
		        COALESCE(metadata, '{}'::jsonb),
		        '{last_scan_triggered}',
		        to_jsonb(NOW()::text)
		    )
		WHERE id = $1 AND tenant_id = $2 AND scan_status IS DISTINCT FROM 'scanning'
	`, t.ID, t.TenantID)
	if err != nil {
		return uuid.Nil, fmt.Errorf("mark cached artifact scanning: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return uuid.Nil, fmt.Errorf("mark cached artifact scanning: %w", err)
	} else if n == 0 {
		var exists bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM cached_artifacts WHERE id = $1 AND tenant_id = $2)`,
			t.ID, t.TenantID).Scan(&exists); err != nil {
			return uuid.Nil, fmt.Errorf("check cached artifact: %w", err)
		}
		if !exists {
			return uuid.Nil, ErrNotFound
		}
		return uuid.Nil, ErrCacheScanInProgress
	}

	queueID := uuid.New()
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO scan_queue (
			id, cached_artifact_id, artifact_path, artifact_type,
			priority, status, tenant_id, created_at
		) VALUES ($1, $2, $3, $4, $5, 'queued', $6, NOW())
		RETURNING id
	`, queueID, t.ID, t.ArtifactPath, t.ArtifactType, priority, t.TenantID).Scan(&queueID); err != nil {
		return uuid.Nil, fmt.Errorf("insert scan queue entry: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return uuid.Nil, fmt.Errorf("queue cache scan: %w", err)
	}
	return queueID, nil
}

// MarkScanProcessing moves a queued cache scan to processing.
func (r *CacheRepository) MarkScanProcessing(ctx context.Context, tenantID, queueID uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE scan_queue
		SET status = 'processing', started_at = NOW()
		WHERE id = $1 AND tenant_id = $2
	`, queueID, tenantID)
	if err != nil {
		return fmt.Errorf("mark cache scan processing: %w", err)
	}
	return nil
}

// MarkScanFailed marks the queue entry and the cached item as failed.
func (r *CacheRepository) MarkScanFailed(ctx context.Context, tenantID, queueID, cachedArtifactID uuid.UUID) error {
	return r.inTx(ctx, "mark cache scan failed", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE scan_queue
			SET status = 'failed', completed_at = NOW()
			WHERE id = $1 AND tenant_id = $2
		`, queueID, tenantID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE cached_artifacts
			SET scan_status = 'failed'
			WHERE id = $1 AND tenant_id = $2
		`, cachedArtifactID, tenantID)
		return err
	})
}

// malwareQuarantine: the cached item is quarantined because of malware. The
// remote proxy and manual scans record such a reason with these words.
const malwareQuarantine = `(COALESCE(is_quarantined, false) AND COALESCE(quarantine_reason, '') LIKE 'malware detected%')`

// MarkScanClean completes a scan that produced no findings: the queue entry
// is completed and the cached item cleared of vulnerabilities and quarantine.
// Quarantine because of malware stays unless the scan looked for malware.
func (r *CacheRepository) MarkScanClean(ctx context.Context, tenantID, queueID, cachedArtifactID uuid.UUID, malwareScanned bool) error {
	return r.inTx(ctx, "mark cache scan clean", func(tx *sql.Tx) error {
		if err := cacheCompleteQueueEntry(ctx, tx, tenantID, queueID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE cached_artifacts
			SET scan_status = 'completed',
			    last_scan_at = NOW(),
			    next_scan_at = NOW() + INTERVAL '7 days',
			    vulnerabilities_count = 0,
			    critical_vulnerabilities = 0,
			    high_vulnerabilities = 0,
			    medium_vulnerabilities = 0,
			    low_vulnerabilities = 0,
			    is_quarantined = NOT $3 AND `+malwareQuarantine+`,
			    malware_scanned = malware_scanned OR $3
			WHERE id = $1 AND tenant_id = $2
		`, cachedArtifactID, tenantID, malwareScanned)
		return err
	})
}

// CacheScanOutcome is the finished result of scanning a cached item.
type CacheScanOutcome struct {
	TenantID             uuid.UUID
	QueueID              uuid.UUID
	CachedArtifactID     uuid.UUID
	ArtifactID           *uuid.UUID // may be nil: not every cache item is a stored artifact
	ArtifactType         string
	StartedAt            time.Time
	DurationSeconds      int
	ScanMetadata         []byte // JSON
	OverallScore         int
	RiskLevel            string
	Summary              string
	VulnerabilityResults []byte // JSON
	Critical             int
	High                 int
	Medium               int
	Low                  int
	Total                int
	Quarantine           bool
	QuarantineReason     string // set for malware
	MalwareScanned       bool   // the scan looked for malware
}

// SaveScanOutcome stores a completed scan (security_scans and scan_results),
// updates the cached item's counts and quarantine flag and completes the
// queue entry, all in one transaction. It returns the scan_results ID.
func (r *CacheRepository) SaveScanOutcome(ctx context.Context, o CacheScanOutcome) (uuid.UUID, error) {
	securityScanID, resultID := uuid.New(), uuid.New()
	err := r.inTx(ctx, "save cache scan outcome", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO security_scans (
				scan_id, tenant_id, artifact_id, status, scan_type,
				priority, vulnerability_scan, malware_scan, license_scan, dependency_scan, started_at, completed_at, duration, metadata
			) VALUES ($1, $2, $3, 'completed', $4, 'high', true, false, false, false, $5, NOW(), $6, $7)
		`, securityScanID, o.TenantID, o.ArtifactID, o.ArtifactType, o.StartedAt,
			o.DurationSeconds, string(o.ScanMetadata)); err != nil {
			return fmt.Errorf("insert security scan: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO scan_results (
				result_id, tenant_id, scan_id, overall_score, risk_level,
				summary, vulnerability_results
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
		`, resultID, o.TenantID, securityScanID, o.OverallScore, o.RiskLevel,
			o.Summary, string(o.VulnerabilityResults)); err != nil {
			return fmt.Errorf("insert scan results: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE cached_artifacts
			SET scan_status = 'completed',
			    scan_results_id = $3,
			    last_scan_at = NOW(),
			    next_scan_at = NOW() + INTERVAL '7 days',
			    vulnerabilities_count = $4,
			    critical_vulnerabilities = $5,
			    high_vulnerabilities = $6,
			    medium_vulnerabilities = $7,
			    low_vulnerabilities = $8,
			    is_quarantined = $9 OR (NOT $10 AND `+malwareQuarantine+`),
			    quarantine_reason = COALESCE(NULLIF($11, ''), quarantine_reason),
			    malware_scanned = malware_scanned OR $10
			WHERE id = $1 AND tenant_id = $2
		`, o.CachedArtifactID, o.TenantID, resultID, o.Total, o.Critical, o.High,
			o.Medium, o.Low, o.Quarantine, o.MalwareScanned, o.QuarantineReason); err != nil {
			return fmt.Errorf("update cached artifact: %w", err)
		}
		return cacheCompleteQueueEntry(ctx, tx, o.TenantID, o.QueueID)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return resultID, nil
}

func cacheCompleteQueueEntry(ctx context.Context, tx *sql.Tx, tenantID, queueID uuid.UUID) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE scan_queue
		SET status = 'completed', completed_at = NOW()
		WHERE id = $1 AND tenant_id = $2
	`, queueID, tenantID)
	return err
}

// Delete removes the tenant's record of a cached item unless it is
// quarantined: that record keeps the item blocked if it is fetched again.
// It reports whether the record was removed, and ErrNotFound when the item
// is not the tenant's.
func (r *CacheRepository) Delete(ctx context.Context, tenantID, id uuid.UUID) (bool, error) {
	var quarantined bool
	err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE(is_quarantined, false) FROM cached_artifacts WHERE id = $1 AND tenant_id = $2
	`, id, tenantID).Scan(&quarantined)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("delete cached artifact: %w", err)
	}
	if quarantined {
		return false, nil
	}
	res, err := r.db.ExecContext(ctx, `
		DELETE FROM cached_artifacts WHERE id = $1 AND tenant_id = $2 AND is_quarantined = false
	`, id, tenantID)
	if err != nil {
		return false, fmt.Errorf("delete cached artifact: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("delete cached artifact: %w", err)
	}
	return n > 0, nil
}

func (r *CacheRepository) inTx(ctx context.Context, op string, fn func(*sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}
