package repoaccess

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Groups come from three places:
//   - "scim": provisioned by the identity provider over SCIM and changed only
//     by it, so SecureStor and the provider never fight over membership.
//   - "sso": synced from the groups claim at each SSO sign-in (SyncSSOGroups).
//     Members follow sign-ins; administrators may rename such a group (Entra
//     ID sends group IDs, not names) or delete it.
//   - "local": created by a tenant administrator in SecureStor, while the
//     organisation's group settings allow it.

// Group management errors.
var (
	ErrGroupNotFound = errors.New("group not found")
	// ErrGroupManaged: the group is provisioned by the identity provider.
	ErrGroupManaged = errors.New("this group is managed by your identity provider (SCIM); change it there")
	// ErrGroupSynced: members of a group synced at sign-in follow the
	// identity provider's groups claim.
	ErrGroupSynced = errors.New("this group's members are synced from your identity provider at sign-in; change them there")
	// ErrGroupName: the name is empty, too long or already used.
	ErrGroupName = errors.New("invalid group name")
)

const (
	// MaxGroupMembers bounds one membership replacement.
	MaxGroupMembers = 5000
	maxGroupNameLen = 255
)

// GroupMember is a user in a group, as shown to administrators.
type GroupMember struct {
	UserID      uuid.UUID `json:"user_id"`
	Username    string    `json:"username"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name,omitempty"`
	Active      bool      `json:"is_active"`
}

// CleanGroupName trims a group name and checks it: 1 to 255 characters, no
// control characters.
func CleanGroupName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("%w: a name is required", ErrGroupName)
	}
	if utf8.RuneCountInString(name) > maxGroupNameLen {
		return "", fmt.Errorf("%w: at most %d characters", ErrGroupName, maxGroupNameLen)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control characters are not allowed", ErrGroupName)
		}
	}
	return name, nil
}

// CreateGroup creates a local group with its initial members.
func (s *Store) CreateGroup(ctx context.Context, tenantID uuid.UUID, name string, members []uuid.UUID) (Group, error) {
	name, err := CleanGroupName(name)
	if err != nil {
		return Group{}, err
	}
	var g Group
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := requireLocalGroups(ctx, tx, tenantID); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO user_groups (tenant_id, display_name, source) VALUES ($1, $2, 'local')
			RETURNING group_id`, tenantID, name).Scan(&g.ID); err != nil {
			return groupNameConflict(err)
		}
		n, err := replaceMembers(ctx, tx, tenantID, g.ID, members)
		if err != nil {
			return err
		}
		g.DisplayName, g.MemberCount, g.Source = name, n, "local"
		return nil
	})
	return g, err
}

// RenameGroup renames a local group, or gives a group synced at sign-in a
// readable name.
func (s *Store) RenameGroup(ctx context.Context, tenantID, groupID uuid.UUID, name string) error {
	name, err := CleanGroupName(name)
	if err != nil {
		return err
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		source, err := lockGroup(ctx, tx, tenantID, groupID, "local", "sso")
		if err != nil {
			return err
		}
		if source == "local" {
			if err := requireLocalGroups(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE user_groups SET display_name = $1, updated_at = now()
			WHERE group_id = $2 AND tenant_id = $3`, name, groupID, tenantID)
		return groupNameConflict(err)
	})
}

// DeleteGroup deletes a local or sign-in-synced group and every repository
// grant made to it (repository_permissions has no foreign key to groups).
// Deleting stays allowed whatever the settings, to clean up.
func (s *Store) DeleteGroup(ctx context.Context, tenantID, groupID uuid.UUID) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := lockGroup(ctx, tx, tenantID, groupID, "local", "sso"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM repository_permissions
			WHERE tenant_id = $1 AND subject_type = 'group' AND subject_id = $2`, tenantID, groupID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM user_groups WHERE group_id = $1 AND tenant_id = $2`, groupID, tenantID)
		return err
	})
}

// GroupMembers lists a group's members (any source).
func (s *Store) GroupMembers(ctx context.Context, tenantID, groupID uuid.UUID) ([]GroupMember, error) {
	var exists bool
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_groups WHERE group_id = $1 AND tenant_id = $2)`,
		groupID, tenantID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrGroupNotFound
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT u.user_id, u.username, u.email,
		       COALESCE(NULLIF(u.display_name, ''), TRIM(COALESCE(u.first_name, '') || ' ' || COALESCE(u.last_name, ''))),
		       COALESCE(u.is_active, true)
		FROM user_group_members m JOIN users u ON u.user_id = m.user_id AND u.tenant_id = m.tenant_id
		WHERE m.group_id = $1 AND m.tenant_id = $2
		ORDER BY lower(u.username)`, groupID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupMember{}
	for rows.Next() {
		var m GroupMember
		if err := rows.Scan(&m.UserID, &m.Username, &m.Email, &m.DisplayName, &m.Active); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetGroupMembers replaces a local group's members. Every user must be in
// the tenant. Access through the group changes on the next request.
func (s *Store) SetGroupMembers(ctx context.Context, tenantID, groupID uuid.UUID, members []uuid.UUID) (int, error) {
	var n int
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := lockGroup(ctx, tx, tenantID, groupID, "local"); err != nil {
			return err
		}
		if err := requireLocalGroups(ctx, tx, tenantID); err != nil {
			return err
		}
		var err error
		n, err = replaceMembers(ctx, tx, tenantID, groupID, members)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE user_groups SET updated_at = now() WHERE group_id = $1 AND tenant_id = $2`, groupID, tenantID)
		return err
	})
	return n, err
}

// lockGroup locks the group row and checks its source is one of allowed.
func lockGroup(ctx context.Context, tx *sql.Tx, tenantID, groupID uuid.UUID, allowed ...string) (string, error) {
	var source string
	err := tx.QueryRowContext(ctx, `SELECT source FROM user_groups WHERE group_id = $1 AND tenant_id = $2 FOR UPDATE`,
		groupID, tenantID).Scan(&source)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", ErrGroupNotFound
	case err != nil:
		return "", err
	}
	for _, a := range allowed {
		if source == a {
			return source, nil
		}
	}
	if source == "sso" {
		return source, ErrGroupSynced
	}
	return source, ErrGroupManaged
}

// replaceMembers sets the group's members to the given users (duplicates
// ignored) and returns how many there are.
func replaceMembers(ctx context.Context, tx *sql.Tx, tenantID, groupID uuid.UUID, members []uuid.UUID) (int, error) {
	ids := uniqueIDs(members)
	if len(ids) > MaxGroupMembers {
		return 0, fmt.Errorf("%w: at most %d members per group", ErrInvalid, MaxGroupMembers)
	}
	if err := countSubjects(ctx, tx, `SELECT COUNT(*) FROM users WHERE tenant_id = $1 AND user_id::text = ANY($2)`, tenantID, ids, "user"); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_group_members WHERE group_id = $1 AND tenant_id = $2`, groupID, tenantID); err != nil {
		return 0, err
	}
	if len(ids) > 0 {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO user_group_members (group_id, user_id, tenant_id)
			SELECT $1, u::uuid, $2 FROM unnest($3::text[]) AS u`, groupID, tenantID, pq.Array(ids)); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func uniqueIDs(in []uuid.UUID) []string {
	seen := make(map[uuid.UUID]bool, len(in))
	out := make([]string, 0, len(in))
	for _, id := range in {
		if id == uuid.Nil || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id.String())
	}
	return out
}

func groupNameConflict(err error) error {
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "23505" {
		return fmt.Errorf("%w: a group with this name already exists", ErrGroupName)
	}
	return err
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
