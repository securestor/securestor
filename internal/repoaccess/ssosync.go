package repoaccess

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// MaxSSOGroupClaims bounds the groups synced from one sign-in. A longer list
// is synced as far as it goes, without removing memberships.
const MaxSSOGroupClaims = 500

// SSOSyncResult reports what one sign-in sync did.
type SSOSyncResult struct {
	// Skipped says why nothing was synced: "disabled", "scim" (SCIM is
	// authoritative) or "incomplete" (the token left groups out).
	Skipped   string
	Joined    int
	Left      int
	Created   int
	TakenOver []string // local groups that became sign-in-synced
	Conflicts []string // claims matching a SCIM group's name: left alone
}

// SyncSSOGroups makes the user's sign-in-synced group memberships match the
// identity provider's groups claim. Groups are matched by the claim value
// (stored as the group's external id; Entra ID sends group object ids, which
// administrators may give readable names). A claim naming a local group takes
// that group over, keeping its repository grants and its other members until
// they next sign in. Run it in the sign-in transaction.
func SyncSSOGroups(ctx context.Context, tx *sql.Tx, tenantID, userID uuid.UUID, claims []string, incomplete bool) (SSOSyncResult, error) {
	var res SSOSyncResult
	gs, err := loadGroupSettings(ctx, tx, tenantID)
	if err != nil {
		return res, err
	}
	switch {
	case !gs.SSOGroupSync:
		res.Skipped = "disabled"
		return res, nil
	case gs.SCIMConnected:
		res.Skipped = "scim"
		return res, nil
	}

	values := cleanClaims(claims)
	if len(values) > MaxSSOGroupClaims {
		values, incomplete = values[:MaxSSOGroupClaims], true
	}
	if incomplete && len(values) == 0 {
		res.Skipped = "incomplete"
		return res, nil
	}

	var want []string
	for _, v := range values {
		id, created, takenOver, err := resolveSSOGroup(ctx, tx, tenantID, v)
		if err != nil {
			return res, err
		}
		switch {
		case id == uuid.Nil:
			res.Conflicts = append(res.Conflicts, v)
			continue
		case created:
			res.Created++
		case takenOver:
			res.TakenOver = append(res.TakenOver, v)
		}
		want = append(want, id.String())
	}

	if len(want) > 0 {
		r, err := tx.ExecContext(ctx, `
			INSERT INTO user_group_members (group_id, user_id, tenant_id)
			SELECT g::uuid, $2, $1 FROM unnest($3::text[]) AS g
			ON CONFLICT (group_id, user_id) DO NOTHING`, tenantID, userID, pq.Array(want))
		if err != nil {
			return res, err
		}
		n, _ := r.RowsAffected()
		res.Joined = int(n)
	}
	if !incomplete {
		// Leave the synced groups the claim no longer lists.
		r, err := tx.ExecContext(ctx, `
			DELETE FROM user_group_members m USING user_groups g
			WHERE m.group_id = g.group_id AND g.tenant_id = $1 AND g.source = 'sso'
			  AND m.tenant_id = $1 AND m.user_id = $2 AND NOT (m.group_id::text = ANY($3::text[]))`,
			tenantID, userID, pq.Array(want))
		if err != nil {
			return res, err
		}
		n, _ := r.RowsAffected()
		res.Left = int(n)
	}
	return res, nil
}

// resolveSSOGroup finds or creates the group for one claim value. It returns
// uuid.Nil when the name belongs to a SCIM group (left alone).
func resolveSSOGroup(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, claim string) (id uuid.UUID, created, takenOver bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT group_id FROM user_groups WHERE tenant_id = $1 AND source = 'sso' AND external_id = $2`,
		tenantID, claim).Scan(&id)
	if err == nil {
		return id, false, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, false, false, err
	}

	var source string
	err = tx.QueryRowContext(ctx, `SELECT group_id, source FROM user_groups
		WHERE tenant_id = $1 AND lower(display_name) = lower($2) FOR UPDATE`, tenantID, claim).Scan(&id, &source)
	switch {
	case err == nil && source == "local":
		if _, err := tx.ExecContext(ctx, `UPDATE user_groups SET source = 'sso', external_id = $3, updated_at = now()
			WHERE tenant_id = $1 AND group_id = $2`, tenantID, id, claim); err != nil {
			return uuid.Nil, false, false, err
		}
		return id, false, true, nil
	case err == nil:
		return uuid.Nil, false, false, nil // a SCIM group, or a synced group renamed to this name
	case !errors.Is(err, sql.ErrNoRows):
		return uuid.Nil, false, false, err
	}

	err = tx.QueryRowContext(ctx, `
		INSERT INTO user_groups (tenant_id, display_name, external_id, source) VALUES ($1, $2, $2, 'sso')
		ON CONFLICT DO NOTHING RETURNING group_id`, tenantID, claim).Scan(&id)
	if err == nil {
		return id, true, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, false, false, err
	}
	// Created concurrently by another sign-in, or the value is another
	// group's external id.
	err = tx.QueryRowContext(ctx, `SELECT group_id FROM user_groups WHERE tenant_id = $1 AND source = 'sso' AND external_id = $2`,
		tenantID, claim).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, false, false, nil
	}
	return id, false, false, err
}

// cleanClaims trims, drops empty or over-long values and duplicates.
func cleanClaims(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || utf8.RuneCountInString(v) > maxGroupNameLen || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
