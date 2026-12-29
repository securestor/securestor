package products

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Store reads and writes products and releases.
type Store struct{ db *sql.DB }

// NewStore creates a store.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

func isUniqueViolation(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23505"
}

const productColumns = `p.product_id, p.tenant_id, p.name, COALESCE(p.description, ''), COALESCE(p.intended_purpose, ''),
	p.category, COALESCE(p.manufacturer, ''), COALESCE(p.manufacturer_address, ''), COALESCE(p.security_contact, ''),
	p.support_period_months, COALESCE(p.support_justification, ''), p.member_states, COALESCE(p.created_by, ''), p.created_at, p.updated_at,
	(SELECT COUNT(*) FROM product_releases r WHERE r.product_id = p.product_id),
	(SELECT COUNT(*) FROM product_releases r WHERE r.product_id = p.product_id AND r.status = 'released'
		AND (r.support_until IS NULL OR r.support_until >= CURRENT_DATE)),
	latest.version, latest.released_at`

const productFrom = ` FROM products p
	LEFT JOIN LATERAL (
		SELECT r.version, r.released_at FROM product_releases r
		WHERE r.product_id = p.product_id AND r.status = 'released'
		ORDER BY r.released_at DESC NULLS LAST, r.created_at DESC LIMIT 1
	) latest ON true`

func scanProduct(row interface{ Scan(...interface{}) error }) (*Product, error) {
	var p Product
	var latestVersion sql.NullString
	var latestAt sql.NullTime
	if err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Description, &p.IntendedPurpose,
		&p.Category, &p.Manufacturer, &p.ManufacturerAddress, &p.SecurityContact,
		&p.SupportPeriodMonths, &p.SupportJustification, pq.Array(&p.MemberStates), &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
		&p.ReleaseCount, &p.SupportedCount, &latestVersion, &latestAt); err != nil {
		return nil, err
	}
	p.ConformityRoute = ConformityRoute(p.Category)
	p.LatestVersion = latestVersion.String
	if latestAt.Valid {
		t := latestAt.Time
		p.LatestReleasedAt = &t
	}
	return &p, nil
}

// ListProducts lists the tenant's products by name.
func (s *Store) ListProducts(ctx context.Context, tenantID uuid.UUID) ([]Product, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+productColumns+productFrom+`
		WHERE p.tenant_id = $1 ORDER BY lower(p.name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Product{}
	for rows.Next() {
		p, err := scanProduct(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// GetProduct returns one product.
func (s *Store) GetProduct(ctx context.Context, tenantID, id uuid.UUID) (*Product, error) {
	p, err := scanProduct(s.db.QueryRowContext(ctx, `SELECT `+productColumns+productFrom+`
		WHERE p.tenant_id = $1 AND p.product_id = $2`, tenantID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

// CreateProduct adds a product.
func (s *Store) CreateProduct(ctx context.Context, tenantID uuid.UUID, in ProductInput, actor string) (*Product, error) {
	if err := in.Normalize(); err != nil {
		return nil, err
	}
	var id uuid.UUID
	err := s.db.QueryRowContext(ctx, `INSERT INTO products (tenant_id, name, description, intended_purpose, category,
			manufacturer, manufacturer_address, security_contact, support_period_months, support_justification, created_by, member_states)
		VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''), $5, NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), $9, NULLIF($10, ''), NULLIF($11, ''), $12)
		RETURNING product_id`,
		tenantID, in.Name, in.Description, in.IntendedPurpose, in.Category, in.Manufacturer, in.ManufacturerAddress,
		in.SecurityContact, in.SupportPeriodMonths, in.SupportJustification, actor, pq.Array(in.MemberStates)).Scan(&id)
	if isUniqueViolation(err) {
		return nil, fmt.Errorf("%w: a product named %q already exists", ErrDuplicate, in.Name)
	}
	if err != nil {
		return nil, err
	}
	return s.GetProduct(ctx, tenantID, id)
}

// UpdateProduct replaces a product's fields.
func (s *Store) UpdateProduct(ctx context.Context, tenantID, id uuid.UUID, in ProductInput) (*Product, error) {
	if err := in.Normalize(); err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE products SET name = $3, description = NULLIF($4, ''),
			intended_purpose = NULLIF($5, ''), category = $6, manufacturer = NULLIF($7, ''),
			manufacturer_address = NULLIF($8, ''), security_contact = NULLIF($9, ''),
			support_period_months = $10, support_justification = NULLIF($11, ''), member_states = $12, updated_at = NOW()
		WHERE tenant_id = $1 AND product_id = $2`,
		tenantID, id, in.Name, in.Description, in.IntendedPurpose, in.Category, in.Manufacturer,
		in.ManufacturerAddress, in.SecurityContact, in.SupportPeriodMonths, in.SupportJustification,
		pq.Array(in.MemberStates))
	if isUniqueViolation(err) {
		return nil, fmt.Errorf("%w: a product named %q already exists", ErrDuplicate, in.Name)
	}
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	return s.GetProduct(ctx, tenantID, id)
}

// DeleteProduct removes a product with its releases. The database refuses while
// one of them is protected (repository.ReleaseViolation), and so it does for
// DeleteRelease and for an update that would end the protection.
func (s *Store) DeleteProduct(ctx context.Context, tenantID, id uuid.UUID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM products WHERE tenant_id = $1 AND product_id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

const releaseColumns = `r.release_id, r.tenant_id, r.product_id, p.name, r.version, r.status, r.released_at, r.support_until,
	COALESCE(r.notes, ''), COALESCE(r.created_by, ''), r.created_at, r.updated_at,
	(SELECT COUNT(*) FROM product_release_artifacts ra WHERE ra.release_id = r.release_id),
	release_keep_until(r.status, r.released_at, r.support_until, r.created_at),
	r.protection_lifted_at, COALESCE(r.protection_lifted_by, ''), COALESCE(r.protection_lift_reason, ''),
	EXISTS (SELECT 1 FROM release_technical_files f WHERE f.release_id = r.release_id)`

func scanRelease(row interface{ Scan(...interface{}) error }) (*Release, error) {
	var r Release
	var releasedAt, supportUntil, keepUntil, liftedAt sql.NullTime
	var frozen bool // it has a technical file that has to be kept
	if err := row.Scan(&r.ID, &r.TenantID, &r.ProductID, &r.ProductName, &r.Version, &r.Status, &releasedAt, &supportUntil,
		&r.Notes, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt, &r.ArtifactCount,
		&keepUntil, &liftedAt, &r.ProtectionLiftedBy, &r.ProtectionLiftReason, &frozen); err != nil {
		return nil, err
	}
	if releasedAt.Valid {
		t := releasedAt.Time
		r.ReleasedAt = &t
	}
	if supportUntil.Valid {
		t := supportUntil.Time
		r.SupportUntil = &t
	}
	now := time.Now()
	r.SupportStatus = SupportStatus(r.SupportUntil, now)
	if keepUntil.Valid {
		r.KeepUntil = &keepUntil.Time
	}
	if liftedAt.Valid {
		r.ProtectionLiftedAt = &liftedAt.Time
	}
	r.Protected = r.KeepUntil != nil && r.ProtectionLiftedAt == nil && (r.ArtifactCount > 0 || frozen) &&
		SupportStatus(r.KeepUntil, now) == SupportActive
	return &r, nil
}

// ListReleases lists a product's releases, newest first.
func (s *Store) ListReleases(ctx context.Context, tenantID, productID uuid.UUID) ([]Release, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+releaseColumns+` FROM product_releases r
		JOIN products p ON p.product_id = r.product_id
		WHERE r.tenant_id = $1 AND r.product_id = $2
		ORDER BY r.released_at DESC NULLS FIRST, r.created_at DESC`, tenantID, productID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Release{}
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetRelease returns one release of a product with its artifacts.
func (s *Store) GetRelease(ctx context.Context, tenantID, productID, releaseID uuid.UUID) (*Release, error) {
	r, err := scanRelease(s.db.QueryRowContext(ctx, `SELECT `+releaseColumns+` FROM product_releases r
		JOIN products p ON p.product_id = r.product_id
		WHERE r.tenant_id = $1 AND r.product_id = $2 AND r.release_id = $3`, tenantID, productID, releaseID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Artifacts, err = s.releaseArtifacts(ctx, tenantID, releaseID)
	return r, err
}

func (s *Store) releaseArtifacts(ctx context.Context, tenantID, releaseID uuid.UUID) ([]ReleaseArtifact, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.artifact_id, a.name, a.version, a.type, a.repository_id,
			COALESCE(rp.name, ''), a.checksum, COALESCE(a.metadata->>'original_filename', '')
		FROM product_release_artifacts ra
		JOIN artifacts a ON a.artifact_id = ra.artifact_id AND a.tenant_id = ra.tenant_id
		LEFT JOIN repositories rp ON rp.repository_id = a.repository_id
		WHERE ra.tenant_id = $1 AND ra.release_id = $2
		ORDER BY a.name, a.version`, tenantID, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReleaseArtifact{}
	for rows.Next() {
		var a ReleaseArtifact
		if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.Type, &a.RepositoryID, &a.RepositoryName, &a.Checksum, &a.Filename); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CreateRelease adds a release to a product, with its artifacts.
func (s *Store) CreateRelease(ctx context.Context, tenantID, productID uuid.UUID, in ReleaseInput, actor string) (*Release, error) {
	p, err := s.GetProduct(ctx, tenantID, productID)
	if err != nil {
		return nil, err
	}
	r, err := in.validate(p)
	if err != nil {
		return nil, err
	}
	var id uuid.UUID
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `INSERT INTO product_releases (tenant_id, product_id, version, status,
				released_at, support_until, notes, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, ''), NULLIF($8, '')) RETURNING release_id`,
			tenantID, productID, r.Version, r.Status, r.ReleasedAt, r.SupportUntil, r.Notes, actor).Scan(&id)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: release %s already exists", ErrDuplicate, r.Version)
		}
		if err != nil {
			return err
		}
		return setArtifacts(ctx, tx, tenantID, id, in.ArtifactIDs)
	})
	if err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tenantID, productID, id)
}

// UpdateRelease replaces a release's fields; artifact_ids, when given (even
// empty), replaces its artifacts.
func (s *Store) UpdateRelease(ctx context.Context, tenantID, productID, releaseID uuid.UUID, in ReleaseInput, setArtifactList bool) (*Release, error) {
	p, err := s.GetProduct(ctx, tenantID, productID)
	if err != nil {
		return nil, err
	}
	r, err := in.validate(p)
	if err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE product_releases SET version = $4, status = $5, released_at = $6,
				support_until = $7, notes = NULLIF($8, ''), updated_at = NOW()
			WHERE tenant_id = $1 AND product_id = $2 AND release_id = $3`,
			tenantID, productID, releaseID, r.Version, r.Status, r.ReleasedAt, r.SupportUntil, r.Notes)
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: release %s already exists", ErrDuplicate, r.Version)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if !setArtifactList {
			return nil
		}
		return setArtifacts(ctx, tx, tenantID, releaseID, in.ArtifactIDs)
	})
	if err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tenantID, productID, releaseID)
}

// DeleteRelease removes a release.
func (s *Store) DeleteRelease(ctx context.Context, tenantID, productID, releaseID uuid.UUID) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM product_releases WHERE tenant_id = $1 AND product_id = $2 AND release_id = $3`,
		tenantID, productID, releaseID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// setArtifacts replaces a release's artifacts, checking they are the tenant's.
func setArtifacts(ctx context.Context, tx *sql.Tx, tenantID, releaseID uuid.UUID, ids []uuid.UUID) error {
	ids = uniqueIDs(ids)
	if len(ids) > maxArtifacts {
		return invalid("a release can list at most %d artifacts", maxArtifacts)
	}
	if len(ids) > 0 {
		var found int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM artifacts WHERE tenant_id = $1 AND artifact_id = ANY($2)`,
			tenantID, pq.Array(ids)).Scan(&found); err != nil {
			return err
		}
		if found != len(ids) {
			return invalid("%d of the artifacts were not found", len(ids)-found)
		}
	}
	// Only those that are no longer listed: a protected release refuses to lose one.
	if _, err := tx.ExecContext(ctx, `DELETE FROM product_release_artifacts
		WHERE tenant_id = $1 AND release_id = $2 AND NOT artifact_id = ANY($3)`,
		tenantID, releaseID, pq.Array(ids)); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO product_release_artifacts (tenant_id, release_id, artifact_id)
		SELECT $1::uuid, $2::uuid, unnest($3::uuid[]) ON CONFLICT DO NOTHING`, tenantID, releaseID, pq.Array(ids))
	return err
}

// SetProtection lifts the protection of a release, or restores it. While it is
// lifted, the release and its artifacts can be deleted.
func (s *Store) SetProtection(ctx context.Context, tenantID, productID, releaseID uuid.UUID, lift bool, reason, actor string) (*Release, error) {
	r, err := s.GetRelease(ctx, tenantID, productID, releaseID)
	if err != nil {
		return nil, err
	}
	reason = strings.TrimSpace(reason)
	switch {
	case lift && !r.Protected:
		return nil, invalid("release %s is not protected", r.Version)
	case lift && (len(reason) < minLiftReason || len(reason) > maxText):
		return nil, invalid("a reason of %d to %d characters is required", minLiftReason, maxText)
	case !lift && r.ProtectionLiftedAt == nil:
		return nil, invalid("the protection of release %s is not lifted", r.Version)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE product_releases SET
			protection_lifted_at = CASE WHEN $3 THEN now() END,
			protection_lifted_by = CASE WHEN $3 THEN NULLIF($4, '') END,
			protection_lift_reason = CASE WHEN $3 THEN $5 END, updated_at = now()
		WHERE tenant_id = $1 AND release_id = $2`, tenantID, releaseID, lift, actor, reason); err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tenantID, productID, releaseID)
}

// ReleaseRef names a release an artifact belongs to.
type ReleaseRef struct {
	ProductID     uuid.UUID  `json:"product_id"`
	ProductName   string     `json:"product_name"`
	ReleaseID     uuid.UUID  `json:"release_id"`
	Version       string     `json:"version"`
	Status        string     `json:"status"`
	SupportUntil  *time.Time `json:"support_until,omitempty"`
	SupportStatus string     `json:"support_status"`
}

// ReleasesForArtifacts lists the releases each artifact belongs to.
func (s *Store) ReleasesForArtifacts(ctx context.Context, tenantID uuid.UUID, artifactIDs []uuid.UUID) (map[uuid.UUID][]ReleaseRef, error) {
	out := map[uuid.UUID][]ReleaseRef{}
	if len(artifactIDs) == 0 {
		return out, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ra.artifact_id, p.product_id, p.name, r.release_id, r.version, r.status, r.support_until
		FROM product_release_artifacts ra
		JOIN product_releases r ON r.release_id = ra.release_id
		JOIN products p ON p.product_id = r.product_id
		WHERE ra.tenant_id = $1 AND ra.artifact_id = ANY($2)
		ORDER BY p.name, r.released_at DESC NULLS FIRST`, tenantID, pq.Array(artifactIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	for rows.Next() {
		var aid uuid.UUID
		var ref ReleaseRef
		var until sql.NullTime
		if err := rows.Scan(&aid, &ref.ProductID, &ref.ProductName, &ref.ReleaseID, &ref.Version, &ref.Status, &until); err != nil {
			return nil, err
		}
		if until.Valid {
			t := until.Time
			ref.SupportUntil = &t
		}
		ref.SupportStatus = SupportStatus(ref.SupportUntil, now)
		out[aid] = append(out[aid], ref)
	}
	return out, rows.Err()
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
