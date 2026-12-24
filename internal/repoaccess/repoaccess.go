// Package repoaccess implements per-repository permissions.
//
// Tenant roles (viewer, developer, artifact_admin, ...) decide what a user may
// do across the tenant. A repository can additionally be restricted by
// granting access to named users and groups (repository_permissions):
//
//   - A repository without grants is unrestricted: tenant roles apply as before.
//   - A restricted repository is visible only to tenant administrators and to
//     users granted access directly or through a group. Everyone else gets
//     404, so the repository's existence is not revealed.
//   - A grant caps what the user may do in that repository (read < write <
//     manage), and never lifts them above their tenant role: a viewer with a
//     write grant still cannot push. Manage lets a non-admin change the
//     repository's settings, members and permissions.
//
// The same decision is applied by the web API (Middleware), the native
// package-manager registries and list filtering (HiddenRepositories), so a
// restriction cannot be bypassed by switching clients.
package repoaccess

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

// Level is an access level in one repository.
type Level int8

const (
	None   Level = 0
	Read   Level = 1
	Write  Level = 2
	Manage Level = 3
)

// String returns the API name of the level.
func (l Level) String() string {
	switch l {
	case Read:
		return "read"
	case Write:
		return "write"
	case Manage:
		return "manage"
	default:
		return "none"
	}
}

// ParseLevel parses an API level name.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "read":
		return Read, nil
	case "write":
		return Write, nil
	case "manage", "admin":
		return Manage, nil
	}
	return None, fmt.Errorf("unknown access level %q (want read, write or manage)", s)
}

// Caller is who is asking, as tenant roles see them.
type Caller struct {
	UserID   uuid.UUID
	TenantID uuid.UUID
	// TenantAdmin bypasses repository restrictions.
	TenantAdmin bool
	// RoleLevel is the most the caller's tenant role allows in any repository:
	// Read for viewers and auditors, Write for developers and security
	// admins, Manage for artifact admins.
	RoleLevel Level
}

// Effective is a caller's standing in one repository.
type Effective struct {
	// Restricted is true when the repository has grants.
	Restricted bool
	// Granted is the highest grant the caller holds (directly or by group).
	Granted Level
}

// Allowed returns the level the caller has in the repository.
func (e Effective) Allowed(c Caller) Level {
	if c.TenantAdmin {
		return Manage
	}
	if !e.Restricted {
		return c.RoleLevel
	}
	if e.Granted == None {
		return None
	}
	// The grant gives at least read; changes also need a role that allows them
	if c.RoleLevel < Write {
		return Read
	}
	return e.Granted
}

// Decision is the outcome of a check: Allow, or the status to answer with.
type Decision int

const (
	Allow Decision = iota
	// Hidden: the caller may not even see the repository (answer 404).
	Hidden
	// Forbidden: the caller sees it but may not do this (answer 403).
	Forbidden
)

// Decide checks the caller against a needed level.
func Decide(e Effective, c Caller, need Level) Decision {
	got := e.Allowed(c)
	switch {
	case got >= need:
		return Allow
	case got == None:
		return Hidden
	default:
		return Forbidden
	}
}

// Grant is one repository permission.
type Grant struct {
	ID           uuid.UUID `json:"id"`
	RepositoryID uuid.UUID `json:"repository_id"`
	SubjectType  string    `json:"subject_type"`
	SubjectID    uuid.UUID `json:"subject_id"`
	SubjectName  string    `json:"subject_name,omitempty"`
	Level        string    `json:"level"`
	CreatedAt    time.Time `json:"created_at"`
}

// GrantInput is a grant to set.
type GrantInput struct {
	SubjectType string    `json:"subject_type"`
	SubjectID   uuid.UUID `json:"subject_id"`
	Level       string    `json:"level"`
}

// ErrInvalid wraps input errors (answer 400).
var ErrInvalid = errors.New("invalid permission")

// Store reads and writes repository permissions. The caller's context must
// carry the tenant's database scope.
type Store struct {
	DB *sql.DB
}

// NewStore returns a Store.
func NewStore(db *sql.DB) *Store { return &Store{DB: db} }

const effectiveSQL = `
SELECT EXISTS (SELECT 1 FROM repository_permissions WHERE repository_id = $1 AND tenant_id = $2),
       COALESCE((
         SELECT MAX(rp.level) FROM repository_permissions rp
         WHERE rp.repository_id = $1 AND rp.tenant_id = $2
           AND ((rp.subject_type = 'user' AND rp.subject_id = $3)
             OR (rp.subject_type = 'group' AND rp.subject_id IN (
                   SELECT m.group_id FROM user_group_members m
                   WHERE m.user_id = $3 AND m.tenant_id = $2)))
       ), 0)`

// Effective returns the caller's standing in a repository.
func (s *Store) Effective(ctx context.Context, tenantID, repoID, userID uuid.UUID) (Effective, error) {
	var e Effective
	var lvl int
	if err := s.DB.QueryRowContext(ctx, effectiveSQL, repoID, tenantID, userID).Scan(&e.Restricted, &lvl); err != nil {
		return Effective{}, err
	}
	e.Granted = Level(lvl)
	return e, nil
}

// Check decides whether the caller may act at the needed level in a repository.
func (s *Store) Check(ctx context.Context, c Caller, repoID uuid.UUID, need Level) (Decision, error) {
	if c.TenantAdmin {
		return Allow, nil
	}
	e, err := s.Effective(ctx, c.TenantID, repoID, c.UserID)
	if err != nil {
		return Forbidden, err
	}
	return Decide(e, c, need), nil
}

// HiddenRepositories returns the restricted repositories of the tenant that
// the caller holds no grant on (nil for tenant admins). List endpoints drop them.
func (s *Store) HiddenRepositories(ctx context.Context, c Caller) (map[uuid.UUID]bool, error) {
	if c.TenantAdmin {
		return nil, nil
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT DISTINCT rp.repository_id FROM repository_permissions rp
		WHERE rp.tenant_id = $1
		  AND NOT EXISTS (
		    SELECT 1 FROM repository_permissions g
		    WHERE g.repository_id = rp.repository_id AND g.tenant_id = $1
		      AND ((g.subject_type = 'user' AND g.subject_id = $2)
		        OR (g.subject_type = 'group' AND g.subject_id IN (
		              SELECT m.group_id FROM user_group_members m
		              WHERE m.user_id = $2 AND m.tenant_id = $1))))`, c.TenantID, c.UserID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	hidden := map[uuid.UUID]bool{}
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		hidden[id] = true
	}
	return hidden, rows.Err()
}

// List returns a repository's grants with the subjects' names.
func (s *Store) List(ctx context.Context, tenantID, repoID uuid.UUID) ([]Grant, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT rp.permission_id, rp.repository_id, rp.subject_type, rp.subject_id, rp.level, rp.created_at,
		       COALESCE(CASE rp.subject_type
		         WHEN 'user'  THEN (SELECT COALESCE(NULLIF(u.display_name, ''), u.username) FROM users u WHERE u.user_id = rp.subject_id)
		         WHEN 'group' THEN (SELECT g.display_name FROM user_groups g WHERE g.group_id = rp.subject_id)
		       END, '')
		FROM repository_permissions rp
		WHERE rp.repository_id = $1 AND rp.tenant_id = $2
		ORDER BY rp.subject_type, rp.created_at, rp.permission_id`, repoID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Grant{}
	for rows.Next() {
		var g Grant
		var lvl int
		if err := rows.Scan(&g.ID, &g.RepositoryID, &g.SubjectType, &g.SubjectID, &lvl, &g.CreatedAt, &g.SubjectName); err != nil {
			return nil, err
		}
		g.Level = Level(lvl).String()
		out = append(out, g)
	}
	return out, rows.Err()
}

// MaxGrants bounds one repository's grant list.
const MaxGrants = 500

// Replace sets a repository's grants to exactly the given list, in one
// transaction. Subjects must belong to the tenant. An empty list makes the
// repository unrestricted again.
func (s *Store) Replace(ctx context.Context, tenantID, repoID, actor uuid.UUID, in []GrantInput) error {
	if len(in) > MaxGrants {
		return fmt.Errorf("%w: at most %d grants per repository", ErrInvalid, MaxGrants)
	}
	type key struct {
		t  string
		id uuid.UUID
	}
	seen := map[key]bool{}
	var users, groups []string
	levels := make([]Level, len(in))
	for i, g := range in {
		t := strings.ToLower(strings.TrimSpace(g.SubjectType))
		if t != "user" && t != "group" {
			return fmt.Errorf("%w: subject_type must be user or group", ErrInvalid)
		}
		if g.SubjectID == uuid.Nil {
			return fmt.Errorf("%w: subject_id is required", ErrInvalid)
		}
		lvl, err := ParseLevel(g.Level)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		k := key{t, g.SubjectID}
		if seen[k] {
			return fmt.Errorf("%w: %s %s is listed twice", ErrInvalid, t, g.SubjectID)
		}
		seen[k] = true
		levels[i] = lvl
		in[i].SubjectType = t
		if t == "user" {
			users = append(users, g.SubjectID.String())
		} else {
			groups = append(groups, g.SubjectID.String())
		}
	}

	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Serialise concurrent replacements of the same repository's grants
	var owner uuid.UUID
	if err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM repositories WHERE repository_id = $1 AND tenant_id = $2 FOR UPDATE`,
		repoID, tenantID).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: repository not found", ErrInvalid)
		}
		return err
	}
	if err := countSubjects(ctx, tx, `SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND user_id::text = ANY($2)`, tenantID, users, "user"); err != nil {
		return err
	}
	if err := countSubjects(ctx, tx, `SELECT COUNT(*) FROM user_groups WHERE tenant_id = $1 AND group_id::text = ANY($2)`, tenantID, groups, "group"); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM repository_permissions WHERE repository_id = $1 AND tenant_id = $2`, repoID, tenantID); err != nil {
		return err
	}
	var createdBy interface{}
	if actor != uuid.Nil {
		createdBy = actor
	}
	for i, g := range in {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO repository_permissions (tenant_id, repository_id, subject_type, subject_id, level, created_by)
			VALUES ($1, $2, $3, $4, $5, $6)`, tenantID, repoID, g.SubjectType, g.SubjectID, int(levels[i]), createdBy); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func countSubjects(ctx context.Context, tx *sql.Tx, query string, tenantID uuid.UUID, ids []string, what string) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	if err := tx.QueryRowContext(ctx, query, tenantID, pq.Array(ids)).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return fmt.Errorf("%w: a %s in the list does not exist in this tenant", ErrInvalid, what)
	}
	return nil
}

// Delete removes one grant. It reports false when there was none.
func (s *Store) Delete(ctx context.Context, tenantID, repoID, permissionID uuid.UUID) (bool, error) {
	res, err := s.DB.ExecContext(ctx, `
		DELETE FROM repository_permissions WHERE permission_id = $1 AND repository_id = $2 AND tenant_id = $3`,
		permissionID, repoID, tenantID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RepositoryOfArtifact returns the repository an artifact is stored in.
func (s *Store) RepositoryOfArtifact(ctx context.Context, tenantID, artifactID uuid.UUID) (uuid.UUID, bool, error) {
	var id uuid.NullUUID
	err := s.DB.QueryRowContext(ctx, `SELECT repository_id FROM artifacts WHERE artifact_id = $1 AND tenant_id = $2`,
		artifactID, tenantID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !id.Valid) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, err
	}
	return id.UUID, true, nil
}

// RepositoryByName returns a repository id by name in the tenant.
func (s *Store) RepositoryByName(ctx context.Context, tenantID uuid.UUID, name string) (uuid.UUID, bool, error) {
	var id uuid.UUID
	err := s.DB.QueryRowContext(ctx, `SELECT repository_id FROM repositories WHERE tenant_id = $1 AND name = $2`, tenantID, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, err
	}
	return id, true, nil
}

// Group is a tenant user group (provisioned by SCIM or created by an admin).
type Group struct {
	ID          uuid.UUID `json:"id"`
	DisplayName string    `json:"display_name"`
	ExternalID  string    `json:"external_id,omitempty"`
	MemberCount int       `json:"member_count"`
	// Source is "scim" for groups provisioned by the identity provider (only
	// it changes them) or "local" for groups managed in SecureStor.
	Source string `json:"source"`
}

// Groups lists the tenant's groups, for choosing permission subjects.
func (s *Store) Groups(ctx context.Context, tenantID uuid.UUID) ([]Group, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT g.group_id, g.display_name, COALESCE(g.external_id, ''),
		       (SELECT COUNT(*) FROM user_group_members m WHERE m.group_id = g.group_id), g.source
		FROM user_groups g WHERE g.tenant_id = $1 ORDER BY lower(g.display_name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		var g Group
		if err := rows.Scan(&g.ID, &g.DisplayName, &g.ExternalID, &g.MemberCount, &g.Source); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
