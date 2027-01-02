package repository

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
)

type ArtifactRepository struct {
	db *sql.DB
	// sameFile, if set, reports whether a file may not be in the artifact's
	// repository, because it is also in a storage zone that files may not leave.
	sameFile func(*models.Artifact) (bool, error)
}

// SetSameFileCheck sets the check of every new or replaced file.
func (r *ArtifactRepository) SetSameFileCheck(check func(*models.Artifact) (refused bool, err error)) {
	r.sameFile = check
}

// ErrSameFile refuses a file that is also in a storage zone that files may not
// leave. It is meant for the uploader, so it does not say where.
var ErrSameFile = errors.New("this file is also kept in a storage zone that files may not leave, so it cannot be uploaded here; ask an administrator")

func (r *ArtifactRepository) checkSameFile(a *models.Artifact) error {
	if r.sameFile == nil {
		return nil
	}
	refused, err := r.sameFile(a)
	if err != nil {
		return err
	}
	if refused {
		return ErrSameFile
	}
	return nil
}

func NewArtifactRepository(db *sql.DB) *ArtifactRepository {
	return &ArtifactRepository{db: db}
}

// ErrArtifactExists is returned by CreateNew when the repository already holds an artifact
// with this name and version.
var ErrArtifactExists = errors.New("artifact already exists")

// ErrRepositoryNotFound is returned by CreateNew when the artifact's repository is not one of
// its tenant's.
var ErrRepositoryNotFound = errors.New("repository not found")

// CreateNew records an artifact that must not exist yet. Of several concurrent calls for one
// name and version, the database lets exactly one succeed.
func (r *ArtifactRepository) CreateNew(artifact *models.Artifact) error {
	var owned bool
	if err := r.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM repositories WHERE repository_id = $1 AND tenant_id = $2)`,
		artifact.RepositoryID, artifact.TenantID).Scan(&owned); err != nil {
		return fmt.Errorf("failed to check the repository: %w", err)
	}
	if !owned {
		return ErrRepositoryNotFound
	}
	return r.insert(artifact)
}

func (r *ArtifactRepository) Create(artifact *models.Artifact) error {
	return r.CreateOrUpdate(artifact)
}

func (r *ArtifactRepository) CreateOrUpdate(artifact *models.Artifact) error {
	updated, err := r.updateExisting(artifact)
	if err != nil || updated {
		return err
	}
	err = r.insert(artifact)
	if errors.Is(err, ErrArtifactExists) {
		// Created by someone else since the lookup: this write replaces it, as it would have a
		// moment later.
		if updated, uerr := r.updateExisting(artifact); uerr != nil || updated {
			return uerr
		}
	}
	return err
}

// updateExisting updates the artifact with the same repository, name and version, and reports
// whether there was one.
func (r *ArtifactRepository) updateExisting(artifact *models.Artifact) (bool, error) {
	existing, err := r.GetByNameVersionRepo(artifact.Name, artifact.Version, artifact.RepositoryID)
	if err == nil && existing != nil {
		// Artifact exists, update it. Replacing the content of an artifact
		// under a legal hold would destroy what the hold preserves.
		artifact.ID = existing.ID
		contentChanged := artifact.Checksum != existing.Checksum || artifact.Size != existing.Size
		if contentChanged {
			held, err := underLegalHold(r.db, existing.TenantID, existing.RepositoryID, &existing.ID)
			if err != nil {
				return false, fmt.Errorf("failed to check legal holds: %w", err)
			}
			if held {
				return false, ErrUnderLegalHold
			}
			if err := r.checkSameFile(artifact); err != nil {
				return false, err
			}
		}
		if err := r.Update(artifact); err != nil {
			if IsLegalHoldViolation(err) {
				return false, ErrUnderLegalHold
			}
			if IsPromotedViolation(err) {
				return false, ErrPromoted
			}
			if released := ReleaseViolation(err); released != nil {
				return false, released
			}
			return false, err
		}
		// When the content was replaced, earlier scans describe the old bytes
		// and must not decide whether the new ones are served. A metadata-only
		// update (npm dist-tags, NuGet unlist) keeps them.
		if !contentChanged {
			return true, nil
		}
		if _, err := r.db.Exec(`UPDATE security_scans SET status = 'superseded', updated_at = NOW()
			WHERE artifact_id = $1 AND status <> 'superseded'`, artifact.ID); err != nil {
			return false, fmt.Errorf("failed to retire earlier scans: %w", err)
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, nil
}

// uploaderExpr is the uploaded_by value for a user ID parameter: the user, or
// NULL when there is none (an anonymous or system upload, or an account that
// is gone). Erasing a person's uploads and four-eyes promotion rely on it.
func uploaderExpr(param string) string {
	return `(SELECT user_id FROM users WHERE user_id::text = ` + param + `::text)`
}

// insert adds the artifact, or returns ErrArtifactExists.
func (r *ArtifactRepository) insert(artifact *models.Artifact) error {
	if err := r.checkSameFile(artifact); err != nil {
		return err
	}
	metadataJSON, err := marshalMetadata(artifact.Metadata)
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	// Artifact doesn't exist, create new one
	// Use the tenant_id from the artifact (set during upload), not from the repository
	// This ensures storage path matches the database record
	tenantID := artifact.TenantID
	if tenantID == uuid.Nil {
		// Fallback: get tenant_id from the repository if not set on artifact
		err = r.db.QueryRow("SELECT tenant_id FROM repositories WHERE repository_id = $1", artifact.RepositoryID).Scan(&tenantID)
		if err != nil {
			return fmt.Errorf("failed to get tenant_id from artifact or repository: %w", err)
		}
	}

	// Marshal encryption metadata to JSON if present
	var encryptionMetadataJSON interface{}
	if len(artifact.EncryptionMetadata) > 0 {
		jsonBytes, err := json.Marshal(artifact.EncryptionMetadata)
		if err != nil {
			return fmt.Errorf("failed to marshal encryption metadata: %w", err)
		}
		encryptionMetadataJSON = jsonBytes
	} else {
		// Use NULL for empty encryption metadata (not empty string)
		encryptionMetadataJSON = nil
	}

	query := `
        INSERT INTO artifacts (artifact_id, name, version, type, repository_id, tenant_id, size, checksum, 
                              uploaded_by, license, metadata, uploaded_at, created_at, updated_at,
                              encrypted, encryption_version, encrypted_dek, encryption_algorithm, encryption_metadata)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, ` + uploaderExpr("$9") + `, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
        RETURNING artifact_id, uploaded_at, created_at, updated_at, uploaded_by
    `

	now := time.Now()
	err = r.db.QueryRow(query,
		uuid.New(), // artifact_id
		artifact.Name,
		artifact.Version,
		artifact.Type,
		artifact.RepositoryID,
		tenantID, // tenant_id - use from artifact (set during upload)
		artifact.Size,
		artifact.Checksum,
		artifact.UploadedBy,
		artifact.License,
		metadataJSON,
		now, // uploaded_at
		now, // created_at
		now, // updated_at
		artifact.Encrypted,
		artifact.EncryptionVersion,
		artifact.EncryptedDEK,
		artifact.EncryptionAlgorithm,
		encryptionMetadataJSON,
	).Scan(&artifact.ID, &artifact.UploadedAt, &artifact.CreatedAt, &artifact.UpdatedAt, &artifact.UploadedBy)

	if err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" { // unique_violation
			return ErrArtifactExists
		}
		slog.Error("artifact insert failed",
			"artifact_name", artifact.Name,
			"artifact_version", artifact.Version,
			"artifact_type", artifact.Type,
			"metadata_bytes", len(metadataJSON),
			"error", err)
		return fmt.Errorf("failed to create artifact: %w", err)
	}

	// Add tags
	if len(artifact.Tags) > 0 {
		if err := r.addTags(artifact.ID, artifact.Tags); err != nil {
			// Leave nothing behind: the caller removes the content of a failed upload
			if _, derr := r.db.Exec(`DELETE FROM artifacts WHERE artifact_id = $1`, artifact.ID); derr != nil {
				slog.Error("artifact without its tags was not removed", "artifact_id", artifact.ID, "error", derr)
			}
			return err
		}
	}

	// Initialize indexing (skip if table doesn't exist)
	_ = r.initializeIndexing(tenantID, artifact.ID)

	return nil
}

// marshalMetadata encodes metadata for a jsonb column, which cannot hold NUL characters: a
// package description may contain one, and must not make the package unpublishable.
func marshalMetadata(m map[string]interface{}) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil || !bytes.Contains(b, []byte(`\u0000`)) {
		return b, err
	}
	out := b[:0]
	for i := 0; i < len(b); {
		n := 1
		if b[i] == '\\' {
			if n = 2; bytes.HasPrefix(b[i:], []byte(`\u0000`)) {
				i += 6
				continue
			}
		}
		out = append(out, b[i:i+n]...)
		i += n
	}
	return out, nil
}

func (r *ArtifactRepository) GetByID(id uuid.UUID) (*models.Artifact, error) {
	return r.get(id, uuid.NullUUID{})
}

// GetByIDAndTenant is GetByID for an artifact of the given tenant.
func (r *ArtifactRepository) GetByIDAndTenant(id, tenantID uuid.UUID) (*models.Artifact, error) {
	return r.get(id, uuid.NullUUID{UUID: tenantID, Valid: true})
}

func (r *ArtifactRepository) get(id uuid.UUID, tenantID uuid.NullUUID) (*models.Artifact, error) {
	query := `
        SELECT a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, r.name as repository,
               a.size, a.checksum, a.uploaded_by, a.uploaded_at, a.downloads,
               a.license, a.metadata, a.created_at, a.updated_at,
               COALESCE(a.encrypted, false), COALESCE(a.encryption_version, 0), a.encrypted_dek, COALESCE(a.encryption_algorithm, ''), a.encryption_metadata
        FROM artifacts a
        JOIN repositories r ON a.repository_id = r.repository_id
        WHERE a.artifact_id = $1 AND ($2::uuid IS NULL OR a.tenant_id = $2::uuid)
    `

	artifact := &models.Artifact{}
	var metadataJSON []byte
	var encryptionMetadataJSON []byte

	err := r.db.QueryRow(query, id, tenantID).Scan(
		&artifact.ID,
		&artifact.TenantID,
		&artifact.Name,
		&artifact.Version,
		&artifact.Type,
		&artifact.RepositoryID,
		&artifact.Repository,
		&artifact.Size,
		&artifact.Checksum,
		&artifact.UploadedBy,
		&artifact.UploadedAt,
		&artifact.Downloads,
		&artifact.License,
		&metadataJSON,
		&artifact.CreatedAt,
		&artifact.UpdatedAt,
		&artifact.Encrypted,
		&artifact.EncryptionVersion,
		&artifact.EncryptedDEK,
		&artifact.EncryptionAlgorithm,
		&encryptionMetadataJSON,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("artifact not found")
		}
		return nil, fmt.Errorf("failed to get artifact: %w", err)
	}

	if len(metadataJSON) > 0 {
		if err := json.Unmarshal(metadataJSON, &artifact.Metadata); err != nil {
			return nil, fmt.Errorf("failed to unmarshal metadata: %w", err)
		}
	}

	// Unmarshal encryption metadata if present
	if len(encryptionMetadataJSON) > 0 {
		if err := json.Unmarshal(encryptionMetadataJSON, &artifact.EncryptionMetadata); err != nil {
			return nil, fmt.Errorf("failed to unmarshal encryption metadata: %w", err)
		}
	}

	// Load associated data
	artifact.Tags, _ = r.getTags(id)
	artifact.Compliance, _ = r.getCompliance(id)
	artifact.Vulnerabilities, _ = r.getVulnerabilities(id)
	artifact.Indexing, _ = r.getIndexing(id)

	artifact.SizeFormatted = formatSize(artifact.Size)

	return artifact, nil
}

func (r *ArtifactRepository) GetByNameVersionRepo(name, version string, repositoryID uuid.UUID) (*models.Artifact, error) {
	query := `
        SELECT a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, r.name as repository,
               a.size, a.checksum, a.uploaded_by, a.uploaded_at, a.downloads,
               a.license, a.metadata, a.created_at, a.updated_at
        FROM artifacts a
        JOIN repositories r ON a.repository_id = r.repository_id
        WHERE a.name = $1 AND a.version = $2 AND a.repository_id = $3
    `

	artifact := &models.Artifact{}
	var metadataJSON []byte

	err := r.db.QueryRow(query, name, version, repositoryID).Scan(
		&artifact.ID,
		&artifact.TenantID,
		&artifact.Name,
		&artifact.Version,
		&artifact.Type,
		&artifact.RepositoryID,
		&artifact.Repository,
		&artifact.Size,
		&artifact.Checksum,
		&artifact.UploadedBy,
		&artifact.UploadedAt,
		&artifact.Downloads,
		&artifact.License,
		&metadataJSON,
		&artifact.CreatedAt,
		&artifact.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get artifact: %w", err)
	}

	if err := json.Unmarshal(metadataJSON, &artifact.Metadata); err != nil {
		return nil, fmt.Errorf("failed to unmarshal metadata: %w", err)
	}

	// Load associated data
	artifact.Tags, _ = r.getTags(artifact.ID)
	artifact.Compliance, _ = r.getCompliance(artifact.ID)
	artifact.Vulnerabilities, _ = r.getVulnerabilities(artifact.ID)
	artifact.Indexing, _ = r.getIndexing(artifact.ID)

	artifact.SizeFormatted = formatSize(artifact.Size)

	return artifact, nil
}

func (r *ArtifactRepository) Update(artifact *models.Artifact) error {
	metadataJSON, err := marshalMetadata(artifact.Metadata)
	if err != nil {
		return fmt.Errorf("failed to marshal metadata: %w", err)
	}

	// Marshal encryption metadata to JSON if present
	// (an untyped nil is NULL; a nil []byte would be sent as "", which is not JSON)
	var encryptionMetadataJSON interface{}
	if artifact.EncryptionMetadata != nil {
		b, err := json.Marshal(artifact.EncryptionMetadata)
		if err != nil {
			return fmt.Errorf("failed to marshal encryption metadata: %w", err)
		}
		encryptionMetadataJSON = b
	}

	query := `
        UPDATE artifacts 
        SET type = $2, size = $3,
            uploaded_by = CASE WHEN checksum = $4 THEN COALESCE(uploaded_by, ` + uploaderExpr("$5") + `)
                               ELSE ` + uploaderExpr("$5") + ` END,
            checksum = $4,
            license = $6, metadata = $7, updated_at = CURRENT_TIMESTAMP,
            encrypted = $8, encryption_version = $9, encrypted_dek = $10, 
            encryption_algorithm = $11, encryption_metadata = $12
        WHERE artifact_id = $1
        RETURNING uploaded_at, created_at, updated_at, uploaded_by
    `

	err = r.db.QueryRow(query,
		artifact.ID,
		artifact.Type,
		artifact.Size,
		artifact.Checksum,
		artifact.UploadedBy,
		artifact.License,
		metadataJSON,
		artifact.Encrypted,
		artifact.EncryptionVersion,
		artifact.EncryptedDEK,
		artifact.EncryptionAlgorithm,
		encryptionMetadataJSON,
	).Scan(&artifact.UploadedAt, &artifact.CreatedAt, &artifact.UpdatedAt, &artifact.UploadedBy)

	if err != nil {
		return fmt.Errorf("failed to update artifact: %w", err)
	}

	// Update tags if provided
	if len(artifact.Tags) > 0 {
		// Delete existing tags
		_, err := r.db.Exec("DELETE FROM artifact_tags WHERE artifact_id = $1", artifact.ID)
		if err != nil {
			return fmt.Errorf("failed to delete existing tags: %w", err)
		}

		// Add new tags
		if err := r.addTags(artifact.ID, artifact.Tags); err != nil {
			return err
		}
	}

	return nil
}

func (r *ArtifactRepository) List(filter *models.ArtifactFilter) ([]models.Artifact, int, error) {
	whereClause, args := r.buildWhereClause(filter)

	countQuery := fmt.Sprintf(`
        SELECT COUNT(a.artifact_id)
        FROM artifacts a
        JOIN repositories r ON a.repository_id = r.repository_id
        %s
    `, whereClause)

	var total int
	if err := r.db.QueryRow(countQuery, args[:len(args)-2]...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count artifacts: %w", err)
	}

	// Build ORDER BY clause
	orderBy := "ORDER BY a.uploaded_at DESC, a.artifact_id DESC"
	if filter.SortBy != "" {
		direction := "ASC"
		if filter.SortOrder == "desc" {
			direction = "DESC"
		}
		switch filter.SortBy {
		case "name":
			orderBy = fmt.Sprintf("ORDER BY a.name %s, a.artifact_id DESC", direction)
		case "version":
			orderBy = fmt.Sprintf("ORDER BY a.version %s, a.artifact_id DESC", direction)
		case "size":
			orderBy = fmt.Sprintf("ORDER BY a.size %s, a.artifact_id DESC", direction)
		case "uploaded_at":
			orderBy = fmt.Sprintf("ORDER BY a.uploaded_at %s, a.artifact_id DESC", direction)
		case "downloads":
			orderBy = fmt.Sprintf("ORDER BY a.downloads %s, a.artifact_id DESC", direction)
		case "type":
			orderBy = fmt.Sprintf("ORDER BY a.type %s, a.artifact_id DESC", direction)
		default:
			// Default to uploaded_at DESC if invalid sort field
			orderBy = "ORDER BY a.uploaded_at DESC, a.artifact_id DESC"
		}
	}

	query := fmt.Sprintf(`
        SELECT a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, r.name as repository,
               a.size, a.checksum, a.uploaded_by, a.uploaded_at, a.downloads,
               a.license, a.metadata, a.created_at, a.updated_at,
               COALESCE(a.encrypted, false), COALESCE(a.encryption_algorithm, '')
        FROM artifacts a
        JOIN repositories r ON a.repository_id = r.repository_id
        %s
        %s
        LIMIT $%d OFFSET $%d
    `, whereClause, orderBy, len(args)-1, len(args))

	rows, err := r.db.Query(query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list artifacts: %w", err)
	}
	defer rows.Close()

	var artifacts []models.Artifact
	for rows.Next() {
		var artifact models.Artifact
		var metadataJSON []byte

		err := rows.Scan(
			&artifact.ID,
			&artifact.TenantID,
			&artifact.Name,
			&artifact.Version,
			&artifact.Type,
			&artifact.RepositoryID,
			&artifact.Repository,
			&artifact.Size,
			&artifact.Checksum,
			&artifact.UploadedBy,
			&artifact.UploadedAt,
			&artifact.Downloads,
			&artifact.License,
			&metadataJSON,
			&artifact.CreatedAt,
			&artifact.UpdatedAt,
			&artifact.Encrypted,
			&artifact.EncryptionAlgorithm,
		)

		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan artifact: %w", err)
		}

		if err := json.Unmarshal(metadataJSON, &artifact.Metadata); err != nil {
			return nil, 0, fmt.Errorf("failed to unmarshal metadata: %w", err)
		}

		// Load associated data
		artifact.Tags, _ = r.getTags(artifact.ID)
		artifact.Compliance, _ = r.getCompliance(artifact.ID)
		artifact.Vulnerabilities, _ = r.getVulnerabilities(artifact.ID)
		artifact.SizeFormatted = formatSize(artifact.Size)

		artifacts = append(artifacts, artifact)
	}

	return artifacts, total, nil
}

func (r *ArtifactRepository) buildWhereClause(filter *models.ArtifactFilter) (string, []interface{}) {
	var conditions []string
	var args []interface{}
	argPos := 1

	// Repository ID filter
	if filter.RepositoryID != nil {
		conditions = append(conditions, fmt.Sprintf("a.repository_id = $%d", argPos))
		args = append(args, *filter.RepositoryID)
		argPos++
	}

	if filter.Search != "" {
		conditions = append(conditions, fmt.Sprintf(`(
            a.name ILIKE $%d OR 
            a.version ILIKE $%d OR 
            a.checksum ILIKE $%d
        )`, argPos, argPos, argPos))
		args = append(args, "%"+filter.Search+"%")
		argPos++
	}

	if len(filter.Types) > 0 {
		placeholders := make([]string, len(filter.Types))
		for i, t := range filter.Types {
			placeholders[i] = fmt.Sprintf("$%d", argPos)
			args = append(args, t)
			argPos++
		}
		conditions = append(conditions, fmt.Sprintf("a.type IN (%s)", strings.Join(placeholders, ",")))
	}

	if len(filter.Repositories) > 0 {
		placeholders := make([]string, len(filter.Repositories))
		for i, repo := range filter.Repositories {
			placeholders[i] = fmt.Sprintf("$%d", argPos)
			args = append(args, repo)
			argPos++
		}
		conditions = append(conditions, fmt.Sprintf("r.name IN (%s)", strings.Join(placeholders, ",")))
	}

	// TODO: Re-implement compliance status filtering with proper subquery
	// if len(filter.ComplianceStatus) > 0 {
	//     placeholders := make([]string, len(filter.ComplianceStatus))
	//     for i, s := range filter.ComplianceStatus {
	//         placeholders[i] = fmt.Sprintf("$%d", argPos)
	//         args = append(args, s)
	//         argPos++
	//     }
	//     conditions = append(conditions, fmt.Sprintf("ca.status IN (%s)", strings.Join(placeholders, ",")))
	// }

	// Date range filters
	if filter.CreatedAfter != nil {
		conditions = append(conditions, fmt.Sprintf("a.created_at >= $%d", argPos))
		args = append(args, *filter.CreatedAfter)
		argPos++
	}

	if filter.CreatedBefore != nil {
		conditions = append(conditions, fmt.Sprintf("a.created_at <= $%d", argPos))
		args = append(args, *filter.CreatedBefore)
		argPos++
	}

	// Size filters
	if filter.MinSize != nil {
		conditions = append(conditions, fmt.Sprintf("a.size >= $%d", argPos))
		args = append(args, *filter.MinSize)
		argPos++
	}

	if filter.MaxSize != nil {
		conditions = append(conditions, fmt.Sprintf("a.size <= $%d", argPos))
		args = append(args, *filter.MaxSize)
		argPos++
	}

	// Add limit and offset
	if filter.Limit == 0 {
		filter.Limit = 50
	}
	args = append(args, filter.Limit, filter.Offset)

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	return whereClause, args
}

func (r *ArtifactRepository) addTags(artifactID uuid.UUID, tags []string) error {
	// Get tenant_id from the artifact
	var tenantID uuid.UUID
	err := r.db.QueryRow("SELECT tenant_id FROM artifacts WHERE artifact_id = $1", artifactID).Scan(&tenantID)
	if err != nil {
		return fmt.Errorf("failed to get tenant_id for artifact: %w", err)
	}

	for _, tag := range tags {
		_, err := r.db.Exec(
			"INSERT INTO artifact_tags (artifact_id, tenant_id, tag) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
			artifactID, tenantID, tag,
		)
		if err != nil {
			return fmt.Errorf("failed to add tag: %w", err)
		}
	}
	return nil
}

func (r *ArtifactRepository) getTags(artifactID uuid.UUID) ([]string, error) {
	rows, err := r.db.Query("SELECT tag FROM artifact_tags WHERE artifact_id = $1", artifactID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tags []string
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	return tags, nil
}

func (r *ArtifactRepository) getCompliance(artifactID uuid.UUID) (*models.ComplianceAudit, error) {
	query := `
        SELECT audit_id, tenant_id, artifact_id, status, score, auditor, license_compliance,
               security_scan, code_quality, data_privacy, audited_at, created_at, updated_at
        FROM compliance_audits
        WHERE artifact_id = $1
        ORDER BY audited_at DESC
        LIMIT 1
    `

	compliance := &models.ComplianceAudit{}
	err := r.db.QueryRow(query, artifactID).Scan(
		&compliance.AuditID,
		&compliance.TenantID,
		&compliance.ArtifactID,
		&compliance.Status,
		&compliance.Score,
		&compliance.Auditor,
		&compliance.LicenseCompliance,
		&compliance.SecurityScan,
		&compliance.CodeQuality,
		&compliance.DataPrivacy,
		&compliance.AuditedAt,
		&compliance.CreatedAt,
		&compliance.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}

	compliance.LastAudit = compliance.AuditedAt.Format(time.RFC3339)
	compliance.Checks = map[string]string{
		"licenseCompliance": compliance.LicenseCompliance,
		"securityScan":      compliance.SecurityScan,
		"codeQuality":       compliance.CodeQuality,
		"dataPrivacy":       compliance.DataPrivacy,
	}

	return compliance, nil
}

// getVulnerabilities returns the counts of the artifact's latest finished
// scan, or nil when it has never been scanned.
func (r *ArtifactRepository) getVulnerabilities(artifactID uuid.UUID) (*models.Vulnerability, error) {
	v := &models.Vulnerability{ArtifactID: artifactID}
	err := r.db.QueryRow(`SELECT ls.scan_id, ls.status, ls.finished_at, ls.critical, ls.high, ls.medium, ls.low, ls.total, ls.malware, ls.malware_failed
		FROM artifacts a `+scanLateral+`
		WHERE a.artifact_id = $1 AND ls.scan_id IS NOT NULL`, artifactID).Scan(
		&v.ScanID, &v.ScanStatus, &v.ScannedAt, &v.Critical, &v.High, &v.Medium, &v.Low, &v.Total, &v.Malware, &v.MalwareScanFailed)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	v.LastScan = v.ScannedAt.Format(time.RFC3339)
	return v, nil
}

func (r *ArtifactRepository) getIndexing(artifactID uuid.UUID) (*models.ArtifactIndexing, error) {
	query := `SELECT indexing_id, tenant_id, artifact_id, index_status, search_content, keywords, indexed_at, created_at, updated_at
              FROM artifact_indexing WHERE artifact_id = $1`

	indexing := &models.ArtifactIndexing{}
	err := r.db.QueryRow(query, artifactID).Scan(
		&indexing.IndexingID,
		&indexing.TenantID,
		&indexing.ArtifactID,
		&indexing.IndexStatus,
		&indexing.SearchContent,
		&indexing.Keywords,
		&indexing.IndexedAt,
		&indexing.CreatedAt,
		&indexing.UpdatedAt,
	)

	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}

	return indexing, nil
}

func (r *ArtifactRepository) initializeIndexing(tenantID, artifactID uuid.UUID) error {
	_, err := r.db.Exec(`
        INSERT INTO artifact_indexing (tenant_id, artifact_id, index_status, created_at, updated_at)
        VALUES ($1, $2, 'pending', NOW(), NOW())
    `, tenantID, artifactID)
	return err
}

func (r *ArtifactRepository) IncrementDownloads(id uuid.UUID) error {
	_, err := r.db.Exec("UPDATE artifacts SET downloads = downloads + 1 WHERE artifact_id = $1", id)
	return err
}

// Delete removes an artifact record unless a legal hold (ErrUnderLegalHold) or a
// product release (ErrReleased) covers it.
func (r *ArtifactRepository) Delete(id uuid.UUID) error {
	var tenantID, repositoryID uuid.UUID
	err := r.db.QueryRow("SELECT tenant_id, repository_id FROM artifacts WHERE artifact_id = $1", id).Scan(&tenantID, &repositoryID)
	if err == sql.ErrNoRows {
		return fmt.Errorf("artifact not found")
	}
	if err != nil {
		return err
	}
	held, err := underLegalHold(r.db, tenantID, repositoryID, &id)
	if err != nil {
		return fmt.Errorf("failed to check legal holds: %w", err)
	}
	if held {
		return ErrUnderLegalHold
	}
	if n, err := r.deleteWithContent(id, tenantID); err != nil || n > 0 {
		return err
	}
	return fmt.Errorf("artifact not found")
}

// deleteWithContent deletes an artifact's row and, in the same transaction,
// queues its stored content for removal if no other artifact uses it.
func (r *ArtifactRepository) deleteWithContent(id, tenantID uuid.UUID) (int64, error) {
	ctx := context.Background()
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	contents, err := storedContentOf(ctx, tx, tenantID, []uuid.UUID{id})
	if err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, "DELETE FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2", id, tenantID)
	if IsLegalHoldViolation(err) {
		// A hold placed between the check and the delete: the database refused.
		return 0, ErrUnderLegalHold
	}
	if released := ReleaseViolation(err); released != nil {
		return 0, released
	}
	if err != nil {
		return 0, err
	}
	orphans, err := unreferenced(ctx, tx, contents)
	if err != nil {
		return 0, err
	}
	if err := queueContent(ctx, tx, orphans, uuid.Nil, 0); err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// Tenant-aware methods for multi-tenant isolation

// DeleteByTenant removes an artifact of the tenant unless a legal hold
// (ErrUnderLegalHold) or a product release (ErrReleased) covers it.
func (r *ArtifactRepository) DeleteByTenant(id, tenantID uuid.UUID) error {
	var repositoryID uuid.UUID
	err := r.db.QueryRow("SELECT repository_id FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2", id, tenantID).Scan(&repositoryID)
	if err == sql.ErrNoRows {
		return fmt.Errorf("artifact not found or access denied")
	}
	if err != nil {
		return fmt.Errorf("failed to delete artifact: %w", err)
	}
	held, err := underLegalHold(r.db, tenantID, repositoryID, &id)
	if err != nil {
		return fmt.Errorf("failed to check legal holds: %w", err)
	}
	if held {
		return ErrUnderLegalHold
	}
	rowsAffected, err := r.deleteWithContent(id, tenantID)
	if errors.Is(err, ErrUnderLegalHold) || errors.Is(err, ErrReleased) {
		return err
	}
	if err != nil {
		return fmt.Errorf("failed to delete artifact: %w", err)
	}
	if rowsAffected == 0 {
		return fmt.Errorf("artifact not found or access denied")
	}

	return nil
}
