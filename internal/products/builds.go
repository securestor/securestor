package products

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// A product is made from projects (build names, as lifecycles use them). When a build
// of one of them enters a stage that makes product releases, the release of the
// build's version is made, or completed.

// ErrNoProduct: the project is not part of a product.
var ErrNoProduct = errors.New("the project is not part of a product")

const maxProjects = 200 // in one request

// Build is a released build of a project.
type Build struct {
	ID        uuid.UUID
	Project   string
	Number    string
	Version   string
	Promotion uuid.UUID
	Artifacts []uuid.UUID
}

// ReleaseBuild is a build a release was made from.
type ReleaseBuild struct {
	ID      uuid.UUID `json:"id"`
	Project string    `json:"project"`
	Number  string    `json:"number"`
	AddedAt time.Time `json:"added_at"`
}

// Projects lists the projects a product is made from.
func (s *Store) Projects(ctx context.Context, tenantID, productID uuid.UUID) ([]string, error) {
	out := []string{}
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(array_agg(build_name ORDER BY build_name), '{}') FROM product_projects
		WHERE tenant_id = $1 AND product_id = $2`, tenantID, productID).Scan(pq.Array(&out))
	return out, err
}

func projectNames(in []string) ([]string, error) {
	out := []string{}
	for _, n := range in {
		n = strings.TrimSpace(n)
		if n == "" || len(n) > maxName {
			return nil, invalid("a project name has 1 to %d characters", maxName)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

// SetProjects adds projects to a product, from another one if they are in one, and
// takes projects out. A build of an added project that waited for this gets its
// release.
func (s *Store) SetProjects(ctx context.Context, tenantID, productID uuid.UUID, add, remove []string) ([]string, error) {
	if n := len(add) + len(remove); n == 0 || n > maxProjects {
		return nil, invalid("add or remove 1 to %d projects", maxProjects)
	}
	add, err := projectNames(add)
	if err != nil {
		return nil, err
	}
	if remove, err = projectNames(remove); err != nil {
		return nil, err
	}
	if _, err := s.GetProduct(ctx, tenantID, productID); err != nil {
		return nil, err
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM product_projects WHERE tenant_id = $1 AND product_id = $2 AND build_name = ANY($3)`,
			tenantID, productID, pq.Array(remove)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO product_projects (tenant_id, build_name, product_id)
			SELECT $1, n, $2 FROM unnest($3::text[]) n ORDER BY n
			ON CONFLICT (tenant_id, build_name) DO UPDATE SET product_id = EXCLUDED.product_id, added_at = now()
			WHERE product_projects.product_id <> EXCLUDED.product_id`, tenantID, productID, pq.Array(add)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE stage_publications SET status = 'pending', attempts = 0, next_try_at = now(), updated_at = now()
			WHERE tenant_id = $1 AND kind = 'product' AND status = 'skipped' AND build_name = ANY($2)`, tenantID, pq.Array(add))
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.Projects(ctx, tenantID, productID)
}

// ReleaseBuilds lists the builds a release was made from.
func (s *Store) ReleaseBuilds(ctx context.Context, tenantID, releaseID uuid.UUID) ([]ReleaseBuild, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.build_id, b.name, b.number, rb.added_at FROM product_release_builds rb
		JOIN builds b ON b.build_id = rb.build_id WHERE rb.tenant_id = $1 AND rb.release_id = $2 ORDER BY b.name, rb.added_at`, tenantID, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReleaseBuild{}
	for rows.Next() {
		var b ReleaseBuild
		if err := rows.Scan(&b.ID, &b.Project, &b.Number, &b.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// PublishBuild makes the build part of its product's release of the same version, and
// says which release that is. A planned release becomes released today. Several
// projects can make one release together, each with one build. A release is never
// given other content: a second build of the same version is refused.
func (s *Store) PublishBuild(ctx context.Context, tenantID uuid.UUID, b Build) (string, error) {
	var productID uuid.UUID
	err := s.db.QueryRowContext(ctx, `SELECT product_id FROM product_projects WHERE tenant_id = $1 AND build_name = $2`,
		tenantID, b.Project).Scan(&productID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoProduct
	}
	if err != nil {
		return "", err
	}
	p, err := s.GetProduct(ctx, tenantID, productID)
	if err != nil {
		return "", err
	}
	in := ReleaseInput{Version: b.Version}
	if strings.TrimSpace(in.Version) == "" {
		in.Version = b.Number
	}
	r, err := in.validate(p)
	if err != nil {
		return "", err
	}
	name := p.Name + " " + r.Version
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO product_releases (tenant_id, product_id, version, status, released_at, support_until, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, 'lifecycle') ON CONFLICT (product_id, version) DO NOTHING`,
			tenantID, productID, r.Version, r.Status, r.ReleasedAt, r.SupportUntil); err != nil {
			return err
		}
		var id uuid.UUID
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT release_id, status FROM product_releases
			WHERE tenant_id = $1 AND product_id = $2 AND version = $3 FOR UPDATE`, tenantID, productID, r.Version).Scan(&id, &status); err != nil {
			return err
		}
		if status == ReleaseWithdrawn {
			return invalid("release %s was withdrawn", name)
		}
		var other sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT MIN(b.number) FROM product_release_builds rb JOIN builds b ON b.build_id = rb.build_id
			WHERE rb.release_id = $1 AND b.name = $2 AND b.build_id <> $3`, id, b.Project, b.ID).Scan(&other); err != nil {
			return err
		}
		if other.Valid {
			return invalid("release %s was made from %s #%s; give each released build its own version", name, b.Project, other.String)
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT artifact_id FROM product_release_artifacts WHERE release_id = $1
			UNION SELECT unnest($2::uuid[])) a`, id, pq.Array(b.Artifacts)).Scan(&n); err != nil {
			return err
		}
		if n > maxArtifacts {
			return invalid("release %s would list more than %d artifacts", name, maxArtifacts)
		}
		if status == ReleasePlanned {
			if _, err := tx.ExecContext(ctx, `UPDATE product_releases SET status = 'released', released_at = $2,
				support_until = GREATEST(support_until, $3), updated_at = now() WHERE release_id = $1`, id, r.ReleasedAt, r.SupportUntil); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO product_release_builds (release_id, build_id, tenant_id, promotion_id) VALUES ($1, $2, $3, $4)
			ON CONFLICT (release_id, build_id) DO NOTHING`, id, b.ID, tenantID, b.Promotion); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO product_release_artifacts (tenant_id, release_id, artifact_id)
			SELECT $1::uuid, $2::uuid, unnest($3::uuid[]) ON CONFLICT DO NOTHING`, tenantID, id, pq.Array(b.Artifacts))
		return err
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Release %s", name), nil
}
