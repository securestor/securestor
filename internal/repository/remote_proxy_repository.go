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

// RemoteProxyRepository stores the bookkeeping of the remote (pull-through)
// proxy: download records, per-tenant cached artifact rows and the remote
// repository list. Every method on tenant data is scoped to
// one tenant.
type RemoteProxyRepository struct {
	db *sql.DB
}

func NewRemoteProxyRepository(db *sql.DB) *RemoteProxyRepository {
	return &RemoteProxyRepository{db: db}
}

// TenantIDForUser returns the tenant a user belongs to, or ErrNotFound. This
// is a platform-level lookup (it establishes the tenant), so it is not
// tenant-scoped.
func (r *RemoteProxyRepository) TenantIDForUser(ctx context.Context, userID uuid.UUID) (uuid.UUID, error) {
	var tenantID uuid.UUID
	err := r.db.QueryRowContext(ctx, `SELECT tenant_id FROM users WHERE user_id = $1`, userID).Scan(&tenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, ErrNotFound
	}
	if err != nil {
		return uuid.Nil, fmt.Errorf("look up user tenant: %w", err)
	}
	return tenantID, nil
}

// RemoteProxyDownload is one proxied download to record.
type RemoteProxyDownload struct {
	RepositoryID uuid.UUID
	TenantID     uuid.UUID
	ArtifactPath string
	ArtifactType string
	CacheHit     bool
	CacheSource  string
	ResponseTime time.Duration
}

// RecordDownload stores one proxied download.
func (r *RemoteProxyRepository) RecordDownload(ctx context.Context, d RemoteProxyDownload) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO remote_artifact_downloads (
			repository_id, tenant_id, artifact_path, artifact_type,
			cache_hit, cache_source, response_time_ms, downloaded_at
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, NOW()
		)`,
		d.RepositoryID, d.TenantID, d.ArtifactPath, d.ArtifactType,
		d.CacheHit, d.CacheSource, d.ResponseTime.Milliseconds())
	if err != nil {
		return fmt.Errorf("record proxy download: %w", err)
	}
	return nil
}

// RemoteProxyCachedArtifact is a tenant's cached_artifacts row for one
// proxy cache key.
type RemoteProxyCachedArtifact struct {
	TenantID         uuid.UUID
	ArtifactPath     string
	ArtifactType     string
	ArtifactName     string
	ArtifactVersion  string
	CacheKey         string
	SizeBytes        int64
	Checksum         string
	OriginURL        string
	OriginRepository string
	ExpiryAt         time.Time
	MetadataJSON     string
	// ScanStatus is the status of a new row: "pending" for an item a scanner
	// reads, "not_applicable" for indexes, metadata and layers.
	ScanStatus string
	// ContentKind is "package", "metadata" or "layer".
	ContentKind string
	// RepositoryID is the remote repository the item was pulled through, if
	// any (nil for the format-wide /proxy/<format> endpoints).
	RepositoryID *uuid.UUID
}

// UpsertCachedArtifact inserts or refreshes the tenant's cached_artifacts
// row for the cache key and returns its ID. A changed checksum (a moved tag,
// a republished packument) resets the scan to the item's initial status. An
// item no scanner reads is never left waiting for a scan. When the item came
// through a remote repository, that repository is linked to it.
func (r *RemoteProxyRepository) UpsertCachedArtifact(ctx context.Context, a RemoteProxyCachedArtifact) (uuid.UUID, error) {
	status := a.ScanStatus
	if status == "" {
		status = "pending"
	}
	kind := a.ContentKind
	if kind == "" {
		kind = "package"
	}
	var id uuid.UUID
	err := r.db.QueryRowContext(ctx, `
		INSERT INTO cached_artifacts (
			tenant_id, artifact_path, artifact_type, artifact_name, artifact_version,
			cache_level, cache_key, size_bytes, checksum, checksum_algorithm,
			scan_status, origin_url, origin_repository, last_accessed,
			next_scan_at, expiry_at, created_at, updated_at, metadata, content_kind
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NOW(),
			NOW() + INTERVAL '24 hours', $14, NOW(), NOW(), $15, $16
		)
		ON CONFLICT (cache_key, cache_level, tenant_id)
		DO UPDATE SET
			scan_status = CASE
				WHEN EXCLUDED.scan_status = 'not_applicable'
				     AND (cached_artifacts.scan_status IS NULL OR cached_artifacts.scan_status IN ('pending', 'queued'))
				THEN 'not_applicable'
				WHEN EXCLUDED.scan_status = 'pending' AND cached_artifacts.scan_status = 'not_applicable'
				THEN 'pending' -- a later version scans it
				WHEN cached_artifacts.checksum IS DISTINCT FROM EXCLUDED.checksum
				THEN EXCLUDED.scan_status
				ELSE cached_artifacts.scan_status END,
			malware_scanned = cached_artifacts.malware_scanned AND cached_artifacts.checksum IS NOT DISTINCT FROM EXCLUDED.checksum,
			content_kind = EXCLUDED.content_kind,
			size_bytes = EXCLUDED.size_bytes,
			checksum = EXCLUDED.checksum,
			last_accessed = NOW(),
			updated_at = NOW(),
			hit_count = cached_artifacts.hit_count + 1
		RETURNING id`,
		a.TenantID, a.ArtifactPath, a.ArtifactType, a.ArtifactName, a.ArtifactVersion,
		"L1", a.CacheKey, a.SizeBytes, a.Checksum, "sha256",
		status, a.OriginURL, a.OriginRepository, a.ExpiryAt, a.MetadataJSON, kind,
	).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("upsert cached artifact: %w", err)
	}
	if a.RepositoryID != nil && *a.RepositoryID != uuid.Nil {
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO cached_artifact_repositories (cached_artifact_id, repository_id, tenant_id)
			VALUES ($1, $2, $3)
			ON CONFLICT (cached_artifact_id, repository_id) DO UPDATE SET last_served_at = NOW()`,
			id, *a.RepositoryID, a.TenantID); err != nil {
			return id, fmt.Errorf("link cached artifact to repository: %w", err)
		}
	}
	return id, nil
}

// CachedImageTags lists the cache keys of the tenant's image tags whose path starts with prefix,
// those used last first.
func (r *RemoteProxyRepository) CachedImageTags(ctx context.Context, tenantID uuid.UUID, prefix string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT cache_key FROM cached_artifacts
		WHERE tenant_id = $1 AND artifact_type = 'docker' AND content_kind = 'package' AND starts_with(artifact_path, $2)
		ORDER BY last_accessed DESC NULLS LAST LIMIT 100`, tenantID, prefix)
	if err != nil {
		return nil, fmt.Errorf("list cached tags: %w", err)
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// CopyCachedScan gives the items in to the scan result of from. It never quarantines them.
func (r *RemoteProxyRepository) CopyCachedScan(ctx context.Context, tenantID uuid.UUID, from string, to []string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE cached_artifacts t
		SET scan_status = s.scan_status, last_scan_at = s.last_scan_at, next_scan_at = s.next_scan_at,
		    vulnerabilities_count = s.vulnerabilities_count,
		    critical_vulnerabilities = s.critical_vulnerabilities, high_vulnerabilities = s.high_vulnerabilities,
		    medium_vulnerabilities = s.medium_vulnerabilities, low_vulnerabilities = s.low_vulnerabilities,
		    malware_scanned = s.malware_scanned
		FROM cached_artifacts s
		WHERE s.tenant_id = $1 AND s.cache_key = $2 AND s.scan_status IN ('completed', 'quarantined', 'failed')
		  AND t.tenant_id = $1 AND t.cache_key = ANY($3)`, tenantID, from, pq.Array(to))
	if err != nil {
		return fmt.Errorf("copy cached scan: %w", err)
	}
	return nil
}

// LogCacheWrite records that the proxy wrote a tenant's cached artifact.
func (r *RemoteProxyRepository) LogCacheWrite(ctx context.Context, tenantID, cachedArtifactID uuid.UUID) error {
	// access_type must be one of read/write/delete/scan and hit is NOT NULL:
	// a write follows a miss.
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO cache_access_logs (
			tenant_id, cached_artifact_id, access_type, hit, accessed_at
		) VALUES ($1, $2, 'write', false, NOW())`, tenantID, cachedArtifactID)
	if err != nil {
		return fmt.Errorf("log cache write: %w", err)
	}
	return nil
}

// RemoteProxyRepositoryInfo is one active remote repository.
type RemoteProxyRepositoryInfo struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Type            string     `json:"type"`
	RemoteURL       string     `json:"remote_url"`
	CacheEnabled    bool       `json:"cache_enabled"`
	HealthStatus    string     `json:"health_status"`
	LastHealthCheck *time.Time `json:"last_health_check"`
	CreatedAt       time.Time  `json:"created_at"`
}

// ListActiveRepositories returns the tenant's active remote repositories,
// newest first.
func (r *RemoteProxyRepository) ListActiveRepositories(ctx context.Context, tenantID uuid.UUID) ([]RemoteProxyRepositoryInfo, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, type, remote_url, cache_enabled, health_status,
		       last_health_check, created_at
		FROM remote_repositories
		WHERE is_active = true AND tenant_id = $1
		ORDER BY created_at DESC`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("query remote repositories: %w", err)
	}
	defer rows.Close()

	var repos []RemoteProxyRepositoryInfo
	for rows.Next() {
		var ri RemoteProxyRepositoryInfo
		var cacheEnabled sql.NullBool
		var health sql.NullString
		var lastCheck, createdAt sql.NullTime
		if err := rows.Scan(&ri.ID, &ri.Name, &ri.Type, &ri.RemoteURL, &cacheEnabled,
			&health, &lastCheck, &createdAt); err != nil {
			return nil, fmt.Errorf("scan remote repository: %w", err)
		}
		ri.CacheEnabled, ri.HealthStatus, ri.CreatedAt = cacheEnabled.Bool, health.String, createdAt.Time
		if lastCheck.Valid {
			ri.LastHealthCheck = &lastCheck.Time
		}
		repos = append(repos, ri)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read remote repositories: %w", err)
	}
	return repos, nil
}
