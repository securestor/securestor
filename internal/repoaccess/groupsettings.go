package repoaccess

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// Who may manage groups in an organisation (tenant_group_settings).
const (
	// LocalGroupsAuto allows local groups until a SCIM token is active; from
	// then on the identity provider is the only source of groups.
	LocalGroupsAuto = "auto"
	// LocalGroupsAllow always allows them (identity-provider and local groups side by side).
	LocalGroupsAllow = "allow"
	// LocalGroupsDeny never allows them.
	LocalGroupsDeny = "deny"
)

// ErrLocalGroupsOff: the organisation takes its groups from the identity provider.
var ErrLocalGroupsOff = errors.New("groups in this organisation come from your identity provider; local groups cannot be created or changed (see group settings)")

// GroupSettings is an organisation's group configuration and what it means now.
type GroupSettings struct {
	LocalGroups  string `json:"local_groups"`   // auto, allow or deny
	SSOGroupSync bool   `json:"sso_group_sync"` // as configured
	// Derived
	SCIMConnected      bool `json:"scim_connected"`        // an active SCIM token exists
	LocalGroupsAllowed bool `json:"local_groups_allowed"`  // administrators may create and change local groups
	SSOGroupSyncActive bool `json:"sso_group_sync_active"` // sign-in sync runs (configured and no SCIM)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// loadGroupSettings reads the settings (defaults when none are stored).
func loadGroupSettings(ctx context.Context, q rowQuerier, tenantID uuid.UUID) (GroupSettings, error) {
	gs := GroupSettings{LocalGroups: LocalGroupsAuto}
	err := q.QueryRowContext(ctx, `
		SELECT COALESCE(s.local_groups, 'auto'), COALESCE(s.sso_group_sync, false),
		       EXISTS (SELECT 1 FROM scim_tokens t WHERE t.tenant_id = $1 AND t.revoked_at IS NULL
		               AND (t.expires_at IS NULL OR t.expires_at > now()))
		FROM (SELECT $1::uuid AS tenant_id) x
		LEFT JOIN tenant_group_settings s ON s.tenant_id = x.tenant_id`, tenantID).
		Scan(&gs.LocalGroups, &gs.SSOGroupSync, &gs.SCIMConnected)
	if err != nil {
		return gs, err
	}
	gs.derive()
	return gs, nil
}

func (gs *GroupSettings) derive() {
	switch gs.LocalGroups {
	case LocalGroupsAllow:
		gs.LocalGroupsAllowed = true
	case LocalGroupsDeny:
		gs.LocalGroupsAllowed = false
	default:
		gs.LocalGroupsAllowed = !gs.SCIMConnected
	}
	gs.SSOGroupSyncActive = gs.SSOGroupSync && !gs.SCIMConnected
}

// GroupSettings returns the organisation's group settings.
func (s *Store) GroupSettings(ctx context.Context, tenantID uuid.UUID) (GroupSettings, error) {
	return loadGroupSettings(ctx, s.DB, tenantID)
}

// SetGroupSettings stores the organisation's group settings.
func (s *Store) SetGroupSettings(ctx context.Context, tenantID, actor uuid.UUID, localGroups string, ssoGroupSync bool) (GroupSettings, error) {
	switch localGroups {
	case LocalGroupsAuto, LocalGroupsAllow, LocalGroupsDeny:
	default:
		return GroupSettings{}, fmt.Errorf("%w: local_groups must be auto, allow or deny", ErrInvalid)
	}
	var by any
	if actor != uuid.Nil {
		by = actor
	}
	if _, err := s.DB.ExecContext(ctx, `
		INSERT INTO tenant_group_settings (tenant_id, local_groups, sso_group_sync, updated_by, updated_at)
		VALUES ($1, $2, $3, $4, now())
		ON CONFLICT (tenant_id) DO UPDATE SET local_groups = EXCLUDED.local_groups,
			sso_group_sync = EXCLUDED.sso_group_sync, updated_by = EXCLUDED.updated_by, updated_at = now()`,
		tenantID, localGroups, ssoGroupSync, by); err != nil {
		return GroupSettings{}, err
	}
	return s.GroupSettings(ctx, tenantID)
}

// requireLocalGroups refuses local group changes the settings do not allow.
func requireLocalGroups(ctx context.Context, q rowQuerier, tenantID uuid.UUID) error {
	gs, err := loadGroupSettings(ctx, q, tenantID)
	if err != nil {
		return err
	}
	if !gs.LocalGroupsAllowed {
		return ErrLocalGroupsOff
	}
	return nil
}
