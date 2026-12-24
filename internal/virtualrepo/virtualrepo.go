// Package virtualrepo stores virtual (group) repositories: one URL that
// resolves packages from an ordered list of member repositories of the same
// package type, with an optional deploy repository that receives pushes.
//
// Members are hosted (local) or remote repositories of the same tenant and
// package type. Virtual repositories do not nest. Reads search hosted members
// in order, then fall back to the first remote member; a push to a virtual
// repository goes to its deploy repository (a hosted member) or is refused.
package virtualrepo

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/securestor/securestor/internal/models"
)

// TypeVirtual is the repository_type of a virtual repository.
const TypeVirtual = "virtual"

// MaxMembers bounds a virtual repository's member list.
const MaxMembers = 50

// Errors returned by SetMembers.
var (
	ErrNotFound   = errors.New("repository not found")
	ErrNotVirtual = errors.New("repository is not a virtual repository")
	ErrInvalid    = errors.New("invalid virtual repository members")
)

// IsVirtual reports whether the repository is virtual.
func IsVirtual(repo *models.Repository) bool {
	return repo != nil && strings.EqualFold(repo.RepositoryType, TypeVirtual)
}

// Member is a member as the API shows it.
type Member struct {
	RepositoryID   uuid.UUID `json:"repository_id"`
	Name           string    `json:"name"`
	RepositoryType string    `json:"repository_type"`
	Position       int       `json:"position"`
}

// Store reads and writes virtual repository membership. The context must
// carry the tenant's database scope.
type Store struct {
	DB *sql.DB
}

// NewStore returns a Store.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

const repoColumns = `r.repository_id, r.tenant_id, r.name, r.type, COALESCE(r.description, ''),
	COALESCE(r.public_access, false), COALESCE(r.enable_indexing, false), COALESCE(r.remote_url, ''),
	COALESCE(r.settings->>'repository_type', ''), COALESCE(r.created_at, NOW()), COALESCE(r.updated_at, NOW())`

func scanRepo(row interface{ Scan(...any) error }, extra ...any) (models.Repository, error) {
	var r models.Repository
	dest := []any{&r.ID, &r.TenantID, &r.Name, &r.Type, &r.Description, &r.PublicAccess, &r.EnableIndexing,
		&r.RemoteURL, &r.RepositoryType, &r.CreatedAt, &r.UpdatedAt}
	err := row.Scan(append(dest, extra...)...)
	return r, err
}

// Members returns a virtual repository's members in resolution order and its
// deploy repository (nil when it has none).
func (s *Store) Members(ctx context.Context, tenantID, virtualID uuid.UUID) ([]models.Repository, *models.Repository, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT `+repoColumns+`
		FROM virtual_repository_members m
		JOIN repositories r ON r.repository_id = m.member_id AND r.tenant_id = m.tenant_id
		WHERE m.virtual_id = $1 AND m.tenant_id = $2
		ORDER BY m.position`, virtualID, tenantID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var members []models.Repository
	for rows.Next() {
		r, err := scanRepo(rows)
		if err != nil {
			return nil, nil, err
		}
		members = append(members, r)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var deployID uuid.NullUUID
	err = s.DB.QueryRowContext(ctx, `SELECT deploy_repository_id FROM repositories WHERE repository_id = $1 AND tenant_id = $2`,
		virtualID, tenantID).Scan(&deployID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, nil, err
	}
	var deploy *models.Repository
	if deployID.Valid {
		for i := range members {
			if members[i].ID == deployID.UUID {
				d := members[i]
				deploy = &d
			}
		}
	}
	return members, deploy, nil
}

// List returns the API view of a virtual repository's members.
func (s *Store) List(ctx context.Context, tenantID, virtualID uuid.UUID) ([]Member, *uuid.UUID, error) {
	members, deploy, err := s.Members(ctx, tenantID, virtualID)
	if err != nil {
		return nil, nil, err
	}
	out := make([]Member, 0, len(members))
	for i, m := range members {
		out = append(out, Member{RepositoryID: m.ID, Name: m.Name, RepositoryType: memberKind(&m), Position: i})
	}
	var deployID *uuid.UUID
	if deploy != nil {
		id := deploy.ID
		deployID = &id
	}
	return out, deployID, nil
}

func memberKind(r *models.Repository) string {
	t := strings.ToLower(r.RepositoryType)
	if t == "" {
		if r.RemoteURL != "" {
			return "remote"
		}
		return "local"
	}
	return t
}

// IsRemoteKind reports whether a member reads from an upstream.
func IsRemoteKind(r *models.Repository) bool {
	k := memberKind(r)
	return k == "remote" || k == "proxy"
}

// SetMembers replaces a virtual repository's members (in resolution order)
// and its deploy repository, in one transaction.
func (s *Store) SetMembers(ctx context.Context, tenantID, virtualID uuid.UUID, memberIDs []uuid.UUID, deployID *uuid.UUID) error {
	if len(memberIDs) > MaxMembers {
		return fmt.Errorf("%w: at most %d members", ErrInvalid, MaxMembers)
	}
	seen := map[uuid.UUID]bool{}
	ids := make([]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		if id == virtualID {
			return fmt.Errorf("%w: a virtual repository cannot be its own member", ErrInvalid)
		}
		if seen[id] {
			return fmt.Errorf("%w: repository %s is listed twice", ErrInvalid, id)
		}
		seen[id] = true
		ids = append(ids, id.String())
	}
	if deployID != nil && !seen[*deployID] {
		return fmt.Errorf("%w: the deploy repository must be one of the members", ErrInvalid)
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	virtual, err := scanRepo(tx.QueryRowContext(ctx, `SELECT `+repoColumns+` FROM repositories r
		WHERE r.repository_id = $1 AND r.tenant_id = $2 FOR UPDATE`, virtualID, tenantID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !IsVirtual(&virtual) {
		return ErrNotVirtual
	}

	byID := map[uuid.UUID]models.Repository{}
	if len(ids) > 0 {
		rows, err := tx.QueryContext(ctx, `SELECT `+repoColumns+` FROM repositories r
			WHERE r.tenant_id = $1 AND r.repository_id::text = ANY($2)`, tenantID, pq.Array(ids))
		if err != nil {
			return err
		}
		for rows.Next() {
			r, err := scanRepo(rows)
			if err != nil {
				rows.Close()
				return err
			}
			byID[r.ID] = r
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, id := range memberIDs {
		m, ok := byID[id]
		if !ok {
			return fmt.Errorf("%w: repository %s does not exist in this tenant", ErrInvalid, id)
		}
		if IsVirtual(&m) {
			return fmt.Errorf("%w: %s is a virtual repository; virtual repositories do not nest", ErrInvalid, m.Name)
		}
		if !strings.EqualFold(m.Type, virtual.Type) {
			return fmt.Errorf("%w: %s holds %s packages, not %s", ErrInvalid, m.Name, m.Type, virtual.Type)
		}
		if deployID != nil && id == *deployID && memberKind(&m) != "local" {
			return fmt.Errorf("%w: the deploy repository must be a hosted (local) repository", ErrInvalid)
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM virtual_repository_members WHERE virtual_id = $1 AND tenant_id = $2`,
		virtualID, tenantID); err != nil {
		return err
	}
	for pos, id := range memberIDs {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO virtual_repository_members (tenant_id, virtual_id, member_id, position) VALUES ($1, $2, $3, $4)`,
			tenantID, virtualID, id, pos); err != nil {
			return err
		}
	}
	var deploy interface{}
	if deployID != nil {
		deploy = *deployID
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repositories SET deploy_repository_id = $1, updated_at = NOW()
		WHERE repository_id = $2 AND tenant_id = $3`, deploy, virtualID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

// VirtualsContaining lists the virtual repositories a repository is a member of.
func (s *Store) VirtualsContaining(ctx context.Context, tenantID, memberID uuid.UUID) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT r.name FROM virtual_repository_members m
		JOIN repositories r ON r.repository_id = m.virtual_id
		WHERE m.member_id = $1 AND m.tenant_id = $2 ORDER BY r.name`, memberID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}
