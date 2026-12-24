package embedded

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/artifacttypes"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/sbom"
)

// SBOM sources stored in artifact_sboms.source.
const (
	SBOMSourceUploaded  = "uploaded"
	SBOMSourceExtracted = "extracted"
	// SBOMSourceGenerated marks a document produced by the scan pipeline (syft/cdxgen) from
	// the artifact content. It is stored with created_by "generator:<tool>@<version>".
	SBOMSourceGenerated = sbom.SourceGenerated
)

// sbomSourceRank orders sources by precedence. Each artifact has one current SBOM; a new
// document never replaces one from a higher-ranked source. Customer-supplied documents
// (uploaded through the API, or bundled in the artifact by its publisher) always win over a
// generated one, so generation can run on every scan without overwriting what the supplier
// declared. A generated document is replaced by the next generated one (each scan refreshes it).
var sbomSourceRank = map[string]int{
	SBOMSourceGenerated: 1,
	SBOMSourceExtracted: 2,
	SBOMSourceUploaded:  3,
}

// generatorCreatedByPrefix prefixes created_by for generated SBOMs.
const generatorCreatedByPrefix = "generator:"

const (
	componentInsertBatch = 1000
	maxComponentPage     = 500
	maxComponentHits     = 200
)

// SBOMSummary describes the SBOM attached to an artifact.
type SBOMSummary struct {
	ID                  uuid.UUID `json:"sbom_id"`
	ArtifactID          uuid.UUID `json:"artifact_id"`
	Format              string    `json:"format"`
	SpecVersion         string    `json:"spec_version"`
	Source              string    `json:"source"`
	SourcePath          string    `json:"source_path,omitempty"`
	SHA256              string    `json:"sha256"`
	SizeBytes           int       `json:"size_bytes"`
	ComponentCount      int       `json:"component_count"`
	MissingVersionCount int       `json:"missing_version_count"`
	MissingPURLCount    int       `json:"missing_purl_count"`
	CreatedBy           string    `json:"created_by,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// ComponentHit is an artifact that contains a searched component.
type ComponentHit struct {
	ArtifactID       uuid.UUID `json:"artifact_id"`
	ArtifactName     string    `json:"artifact_name"`
	ArtifactVersion  string    `json:"artifact_version"`
	RepositoryID     uuid.UUID `json:"repository_id"`
	ComponentName    string    `json:"component_name"`
	ComponentVersion string    `json:"component_version,omitempty"`
	PURL             string    `json:"purl,omitempty"`
}

// inputError marks an error as bad input while preserving the wrapped cause, so callers can
// still tell a malformed document from an oversized one.
type inputError struct{ err error }

func (e inputError) Error() string        { return e.err.Error() }
func (e inputError) Unwrap() error        { return e.err }
func (e inputError) Is(target error) bool { return target == ErrInvalidInput }

const sbomColumns = `sbom_id, artifact_id, format, spec_version, source, source_path, sha256, size_bytes,
	component_count, missing_version_count, missing_purl_count, created_by, created_at, updated_at`

func scanSBOMSummary(row rowScanner) (*SBOMSummary, error) {
	m := &SBOMSummary{}
	var path, by sql.NullString
	var created, updated sql.NullTime
	if err := row.Scan(&m.ID, &m.ArtifactID, &m.Format, &m.SpecVersion, &m.Source, &path, &m.SHA256, &m.SizeBytes,
		&m.ComponentCount, &m.MissingVersionCount, &m.MissingPURLCount, &by, &created, &updated); err != nil {
		return nil, err
	}
	m.SourcePath, m.CreatedBy = path.String, by.String
	m.CreatedAt, m.UpdatedAt = created.Time, updated.Time
	return m, nil
}

// IngestSBOM validates data as a CycloneDX or SPDX JSON SBOM and stores it for the artifact,
// replacing the previous document. A document extracted from the artifact itself never
// replaces one that was uploaded explicitly, and re-ingesting identical bytes is a no-op, so
// calling this on every scan is cheap.
func (s *Service) IngestSBOM(ctx context.Context, tenantID, artifactID uuid.UUID, data []byte, source, sourcePath, createdBy string) (*SBOMSummary, error) {
	if source == SBOMSourceGenerated {
		// Generated documents are stored only through StoreGeneratedSBOM.
		return nil, fmt.Errorf("%w: unknown sbom source %q", ErrInvalidInput, source)
	}
	sum, err := s.ingestSBOM(ctx, tenantID, artifactID, data, source, sourcePath, createdBy)
	if isUniqueViolation(err) {
		// Another request stored the first SBOM for this artifact between our read and insert;
		// retrying sees it and takes the replace/no-op path.
		return s.ingestSBOM(ctx, tenantID, artifactID, data, source, sourcePath, createdBy)
	}
	return sum, err
}

func isUniqueViolation(err error) bool {
	var pgErr *pq.Error
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// StoreGeneratedSBOM stores a CycloneDX/SPDX document generated by the scan pipeline as the
// artifact's SBOM, for any artifact type.
// The artifact must belong to tenantID. Per sbomSourceRank it never replaces an uploaded or
// extracted SBOM: the returned summary is the artifact's current SBOM, so callers can tell
// whether the generated document was kept (Source == SBOMSourceGenerated and the SHA256
// matches) or a customer-supplied one stayed in place.
func (s *Service) StoreGeneratedSBOM(ctx context.Context, tenantID, artifactID uuid.UUID, data []byte, generator string) (*SBOMSummary, error) {
	generator = strings.TrimSpace(generator)
	if generator == "" {
		return nil, fmt.Errorf("%w: generator is required", ErrInvalidInput)
	}
	createdBy := generatorCreatedByPrefix + generator
	if len(createdBy) > 255 {
		createdBy = createdBy[:255]
	}
	sum, err := s.ingestSBOM(ctx, tenantID, artifactID, data, SBOMSourceGenerated, "", createdBy)
	if isUniqueViolation(err) {
		return s.ingestSBOM(ctx, tenantID, artifactID, data, SBOMSourceGenerated, "", createdBy)
	}
	return sum, err
}

func (s *Service) ingestSBOM(ctx context.Context, tenantID, artifactID uuid.UUID, data []byte, source, sourcePath, createdBy string) (*SBOMSummary, error) {
	if _, ok := sbomSourceRank[source]; !ok {
		return nil, fmt.Errorf("%w: unknown sbom source %q", ErrInvalidInput, source)
	}
	doc, err := sbom.Parse(data)
	if err != nil {
		return nil, inputError{err}
	}
	_, artType, _, err := s.artifactRef(ctx, tenantID, artifactID)
	if err != nil {
		return nil, err
	}
	if _, ok := artifacttypes.Get(artType); !ok {
		return nil, fmt.Errorf("%w: unknown artifact type %q", ErrInvalidInput, artType)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var existingID uuid.UUID
	var existingSHA, existingSource string
	err = tx.QueryRowContext(ctx, `SELECT sbom_id, sha256, source FROM artifact_sboms WHERE artifact_id = $1 AND tenant_id = $2 FOR UPDATE`,
		artifactID, tenantID).Scan(&existingID, &existingSHA, &existingSource)
	exists := err == nil
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	switch {
	case exists && sbomSourceRank[existingSource] > sbomSourceRank[source]:
		// A higher-precedence document is current: keep it.
		return s.commitAndGet(ctx, tx, tenantID, artifactID)
	case exists && existingSHA == doc.SHA256:
		if existingSource != source {
			if _, err := tx.ExecContext(ctx, `UPDATE artifact_sboms SET source = $3, source_path = NULLIF($4,''), created_by = NULLIF($5,''), updated_at = CURRENT_TIMESTAMP
				WHERE artifact_id = $1 AND tenant_id = $2`, artifactID, tenantID, source, sourcePath, createdBy); err != nil {
				return nil, err
			}
		}
		return s.commitAndGet(ctx, tx, tenantID, artifactID)
	}

	sbomID := existingID
	if exists {
		if _, err := tx.ExecContext(ctx, `DELETE FROM artifact_sbom_components WHERE sbom_id = $1 AND tenant_id = $2`, sbomID, tenantID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE artifact_sboms SET format = $3, spec_version = $4, source = $5, source_path = NULLIF($6,''), sha256 = $7,
				size_bytes = $8, component_count = $9, missing_version_count = $10, missing_purl_count = $11, document = $12,
				created_by = NULLIF($13,''), updated_at = CURRENT_TIMESTAMP
			WHERE sbom_id = $1 AND tenant_id = $2`,
			sbomID, tenantID, doc.Format, doc.SpecVersion, source, sourcePath, doc.SHA256, doc.Size, len(doc.Components),
			doc.MissingVersion, doc.MissingPURL, data, createdBy); err != nil {
			return nil, err
		}
	} else {
		err = tx.QueryRowContext(ctx, `
			INSERT INTO artifact_sboms (tenant_id, artifact_id, format, spec_version, source, source_path, sha256, size_bytes,
				component_count, missing_version_count, missing_purl_count, document, created_by)
			VALUES ($1,$2,$3,$4,$5,NULLIF($6,''),$7,$8,$9,$10,$11,$12,NULLIF($13,''))
			RETURNING sbom_id`,
			tenantID, artifactID, doc.Format, doc.SpecVersion, source, sourcePath, doc.SHA256, doc.Size, len(doc.Components),
			doc.MissingVersion, doc.MissingPURL, data, createdBy).Scan(&sbomID)
		if err != nil {
			return nil, err
		}
	}

	if err := insertComponents(ctx, tx, tenantID, artifactID, sbomID, doc.Components); err != nil {
		return nil, err
	}
	return s.commitAndGet(ctx, tx, tenantID, artifactID)
}

func (s *Service) commitAndGet(ctx context.Context, tx *sql.Tx, tenantID, artifactID uuid.UUID) (*SBOMSummary, error) {
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetSBOM(ctx, tenantID, artifactID)
}

func insertComponents(ctx context.Context, tx *sql.Tx, tenantID, artifactID, sbomID uuid.UUID, comps []sbom.Component) error {
	const cols = 9
	for start := 0; start < len(comps); start += componentInsertBatch {
		end := start + componentInsertBatch
		if end > len(comps) {
			end = len(comps)
		}
		var sb strings.Builder
		sb.WriteString(`INSERT INTO artifact_sbom_components (sbom_id, tenant_id, artifact_id, name, version, purl, component_type, supplier, licenses) VALUES `)
		args := make([]interface{}, 0, (end-start)*cols)
		for i, c := range comps[start:end] {
			if i > 0 {
				sb.WriteByte(',')
			}
			n := i * cols
			fmt.Fprintf(&sb, "($%d,$%d,$%d,$%d,NULLIF($%d,''),NULLIF($%d,''),NULLIF($%d,''),NULLIF($%d,''),$%d)",
				n+1, n+2, n+3, n+4, n+5, n+6, n+7, n+8, n+9)
			args = append(args, sbomID, tenantID, artifactID, c.Name, c.Version, c.PURL, c.Type, c.Supplier, pq.Array(c.Licenses))
		}
		if _, err := tx.ExecContext(ctx, sb.String(), args...); err != nil {
			return err
		}
	}
	return nil
}

// GetSBOM returns the SBOM summary for an artifact in the tenant.
func (s *Service) GetSBOM(ctx context.Context, tenantID, artifactID uuid.UUID) (*SBOMSummary, error) {
	m, err := scanSBOMSummary(s.db.QueryRowContext(ctx,
		`SELECT `+sbomColumns+` FROM artifact_sboms WHERE artifact_id = $1 AND tenant_id = $2`, artifactID, tenantID))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return m, err
}

// GetSBOMDocument returns the summary and the original document bytes.
func (s *Service) GetSBOMDocument(ctx context.Context, tenantID, artifactID uuid.UUID) (*SBOMSummary, []byte, error) {
	m, err := s.GetSBOM(ctx, tenantID, artifactID)
	if err != nil {
		return nil, nil, err
	}
	var doc []byte
	if err := s.db.QueryRowContext(ctx, `SELECT document FROM artifact_sboms WHERE sbom_id = $1 AND tenant_id = $2`, m.ID, tenantID).Scan(&doc); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	return m, doc, nil
}

// ListSBOMComponents pages the components of an artifact's SBOM, optionally filtered by a
// case-insensitive name substring. It returns the page and the total number of matches.
func (s *Service) ListSBOMComponents(ctx context.Context, tenantID, artifactID uuid.UUID, nameContains string, limit, offset int) ([]sbom.Component, int, error) {
	if limit < 1 || limit > maxComponentPage {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	if len(nameContains) > 200 {
		return nil, 0, fmt.Errorf("%w: search text too long", ErrInvalidInput)
	}
	if _, err := s.GetSBOM(ctx, tenantID, artifactID); err != nil {
		return nil, 0, err
	}

	const filter = `artifact_id = $1 AND tenant_id = $2 AND ($3 = '' OR position(lower($3) in lower(name)) > 0)`
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifact_sbom_components WHERE `+filter, artifactID, tenantID, nameContains).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, version, purl, component_type, supplier, licenses FROM artifact_sbom_components
		WHERE `+filter+` ORDER BY lower(name), version, component_id LIMIT $4 OFFSET $5`,
		artifactID, tenantID, nameContains, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	comps := []sbom.Component{}
	for rows.Next() {
		var c sbom.Component
		var version, purl, typ, supplier sql.NullString
		var licenses pq.StringArray
		if err := rows.Scan(&c.Name, &version, &purl, &typ, &supplier, &licenses); err != nil {
			return nil, 0, err
		}
		c.Version, c.PURL, c.Type, c.Supplier, c.Licenses = version.String, purl.String, typ.String, supplier.String, licenses
		comps = append(comps, c)
	}
	return comps, total, rows.Err()
}

// FindArtifactsByComponent lists the artifacts whose SBOM contains the named component
// (case-insensitive exact name), optionally at one exact version. It answers "which of
// our products are affected?" when a new vulnerability is published.
func (s *Service) FindArtifactsByComponent(ctx context.Context, tenantID uuid.UUID, name, version string, limit int, hidden ...uuid.UUID) ([]ComponentHit, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: name is required", ErrInvalidInput)
	}
	if len(name) > 200 || len(version) > 200 {
		return nil, fmt.Errorf("%w: name or version too long", ErrInvalidInput)
	}
	if limit < 1 || limit > maxComponentHits {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.artifact_id, a.name, a.version, a.repository_id, c.name, c.version, c.purl
		FROM artifact_sbom_components c
		JOIN artifacts a ON a.artifact_id = c.artifact_id AND a.tenant_id = c.tenant_id
		WHERE c.tenant_id = $1 AND lower(c.name) = lower($2) AND ($3 = '' OR c.version = $3)
		  AND a.repository_id <> ALL(COALESCE($5::uuid[], '{}'))
		ORDER BY a.name, a.version, c.component_id LIMIT $4`, tenantID, name, version, limit, pq.Array(hidden))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	hits := []ComponentHit{}
	for rows.Next() {
		var h ComponentHit
		var cv, purl sql.NullString
		if err := rows.Scan(&h.ArtifactID, &h.ArtifactName, &h.ArtifactVersion, &h.RepositoryID, &h.ComponentName, &cv, &purl); err != nil {
			return nil, err
		}
		h.ComponentVersion, h.PURL = cv.String, purl.String
		hits = append(hits, h)
	}
	return hits, rows.Err()
}

// hasSBOM reports whether the artifact has a supplier-provided SBOM (uploaded or bundled).
// A document the registry generated itself does not satisfy a repository's require_sbom
// policy: that policy asks the publisher to declare the components (CRA Annex I), which a
// best-effort analysis of the binary cannot stand in for.
func (s *Service) hasSBOM(ctx context.Context, tenantID, artifactID uuid.UUID) (bool, error) {
	var has bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM artifact_sboms WHERE artifact_id = $1 AND tenant_id = $2 AND source <> $3)`,
		artifactID, tenantID, SBOMSourceGenerated).Scan(&has)
	return has, err
}

// requireSBOM enforces the repository's require_sbom policy for an artifact.
func (s *Service) requireSBOM(ctx context.Context, tenantID, artifactID uuid.UUID, policy *TrustPolicy) error {
	if !policy.RequireSBOM {
		return nil
	}
	has, err := s.hasSBOM(ctx, tenantID, artifactID)
	if err != nil {
		return err
	}
	if !has {
		return &PolicyViolationError{Reason: "repository requires an SBOM; none is attached to this artifact"}
	}
	return nil
}

// PrepareScan runs before the scanners with the decrypted artifact. It verifies the signature,
// makes sure the artifact's SBOM is stored (extracting one bundled in a zip when none was
// uploaded) and returns the SBOM context for the scanners plus a cleanup function. Failures
// are returned for logging but never abort the scan.
func (s *Service) PrepareScan(ctx context.Context, artifact *models.Artifact, path string) (map[string]interface{}, func(), error) {
	if !artifacttypes.IsEmbedded(artifact.Type) {
		return s.prepareSupplierSBOM(ctx, artifact, path)
	}
	var problems []error
	if _, err := s.VerifyFile(ctx, artifact, path); err != nil {
		problems = append(problems, fmt.Errorf("signature verification: %w", err))
	}

	extra := map[string]interface{}{sbom.MetaState: sbom.StateMissing}
	var data []byte
	var summary *SBOMSummary

	stored, doc, err := s.GetSBOMDocument(ctx, artifact.TenantID, artifact.ID)
	if err == nil && stored.Source == SBOMSourceGenerated {
		// A generated SBOM is a fallback: still prefer one bundled by the publisher.
		if found, ferr := sbom.FindInZip(path); ferr == nil {
			if sum, ierr := s.IngestSBOM(ctx, artifact.TenantID, artifact.ID, found.Data, SBOMSourceExtracted, found.Path, ""); ierr == nil {
				stored, doc = sum, found.Data
			} else {
				problems = append(problems, fmt.Errorf("store extracted sbom: %w", ierr))
			}
		}
	}
	switch {
	case err == nil:
		summary, data = stored, doc
	case errors.Is(err, ErrNotFound):
		found, ferr := sbom.FindInZip(path)
		switch {
		case ferr == nil:
			data = found.Data
			summary, err = s.IngestSBOM(ctx, artifact.TenantID, artifact.ID, found.Data, SBOMSourceExtracted, found.Path, "")
			if err != nil {
				problems = append(problems, fmt.Errorf("store extracted sbom: %w", err))
				summary = &SBOMSummary{Format: found.Doc.Format, Source: SBOMSourceExtracted, ComponentCount: len(found.Doc.Components),
					MissingVersionCount: found.Doc.MissingVersion, MissingPURLCount: found.Doc.MissingPURL}
			}
		case errors.Is(ferr, sbom.ErrNotFound):
			// Nothing bundled in the artifact: the state stays "missing".
		default:
			extra[sbom.MetaState] = sbom.StateInvalid
			extra[sbom.MetaError] = ferr.Error()
		}
	default:
		problems = append(problems, fmt.Errorf("load sbom: %w", err))
	}

	var cleanup func()
	if summary != nil && len(data) > 0 {
		var err error
		if cleanup, err = stageSBOM(extra, summary, data); err != nil {
			problems = append(problems, err)
		}
	}
	return extra, cleanup, errors.Join(problems...)
}

// prepareSupplierSBOM is PrepareScan for artifacts outside the embedded category. Their
// SBOM is optional, so nothing is reported when there is none; but an SBOM the publisher
// supplied (uploaded, or bundled in a generic zip) is staged so its components are matched
// against vulnerability data. An SBOM SecureStor generated is not: the content scanners
// already cover what it lists.
func (s *Service) prepareSupplierSBOM(ctx context.Context, artifact *models.Artifact, path string) (map[string]interface{}, func(), error) {
	var problems []error
	if _, err := s.VerifyFile(ctx, artifact, path); err != nil {
		problems = append(problems, fmt.Errorf("signature verification: %w", err))
	}

	var summary *SBOMSummary
	var data []byte
	stored, doc, err := s.GetSBOMDocument(ctx, artifact.TenantID, artifact.ID)
	switch {
	case err == nil && stored.Source != SBOMSourceGenerated:
		summary, data = stored, doc
	case err != nil && !errors.Is(err, ErrNotFound):
		problems = append(problems, fmt.Errorf("load sbom: %w", err))
		return nil, nil, errors.Join(problems...)
	}

	extra := map[string]interface{}{}
	if summary == nil && artifact.Type == "generic" {
		found, ferr := sbom.FindInZip(path)
		switch {
		case ferr == nil:
			data = found.Data
			summary, err = s.IngestSBOM(ctx, artifact.TenantID, artifact.ID, found.Data, SBOMSourceExtracted, found.Path, "")
			if err != nil {
				problems = append(problems, fmt.Errorf("store extracted sbom: %w", err))
				summary = &SBOMSummary{Format: found.Doc.Format, Source: SBOMSourceExtracted, ComponentCount: len(found.Doc.Components),
					MissingVersionCount: found.Doc.MissingVersion, MissingPURLCount: found.Doc.MissingPURL}
			}
		case errors.Is(ferr, sbom.ErrNotFound):
		default:
			extra[sbom.MetaState] = sbom.StateInvalid
			extra[sbom.MetaError] = ferr.Error()
			return extra, nil, errors.Join(problems...)
		}
	}
	if summary == nil || len(data) == 0 {
		return nil, nil, errors.Join(problems...)
	}
	cleanup, err := stageSBOM(extra, summary, data)
	if err != nil {
		problems = append(problems, err)
	}
	return extra, cleanup, errors.Join(problems...)
}

// stageSBOM writes data where the SBOM scanner accepts it and records the SBOM context in
// extra. It returns the function that removes the staged file.
func stageSBOM(extra map[string]interface{}, summary *SBOMSummary, data []byte) (func(), error) {
	f, err := os.CreateTemp("", sbom.StagePrefix+"*.json")
	if err == nil {
		_, werr := f.Write(data)
		cerr := f.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(f.Name())
			err = errors.Join(werr, cerr)
		}
	}
	if err != nil {
		extra[sbom.MetaState] = sbom.StateError
		extra[sbom.MetaError] = "the stored SBOM could not be prepared for scanning"
		return nil, fmt.Errorf("stage sbom for scanning: %w", err)
	}
	name := f.Name()
	extra[sbom.MetaState] = sbom.StateOK
	extra[sbom.MetaPath] = name
	extra[sbom.MetaFormat] = summary.Format
	extra[sbom.MetaSource] = summary.Source
	extra[sbom.MetaComponents] = summary.ComponentCount
	extra[sbom.MetaMissingVersion] = summary.MissingVersionCount
	extra[sbom.MetaMissingPURL] = summary.MissingPURLCount
	return func() { _ = os.Remove(name) }, nil
}
