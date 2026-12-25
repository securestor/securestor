package promotion

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Team owns projects. Stages can leave their approvals, and who may promote, to
// the team of the project.
type Team struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	// Members promote the team's projects and roll them back.
	Members *Ref `json:"members,omitempty"`
	// Approvers approve their promotions; without them, the members do.
	Approvers    *Ref      `json:"approvers,omitempty"`
	ProjectCount int       `json:"project_count"`
	Projects     []string  `json:"projects,omitempty"` // only when one team is read
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// TeamInput creates or replaces a team.
type TeamInput struct {
	Name            string     `json:"name"`
	Description     string     `json:"description"`
	MemberGroupID   *uuid.UUID `json:"member_group_id"`
	ApproverGroupID *uuid.UUID `json:"approver_group_id"`
}

// TeamProjectsInput moves projects into a team and out of it.
type TeamProjectsInput struct {
	Add    []string `json:"add"`
	Remove []string `json:"remove"`
}

const maxTeamProjects = 500 // in one request

func (in TeamInput) normalize() (TeamInput, error) {
	in.Name, in.Description = strings.TrimSpace(in.Name), strings.TrimSpace(in.Description)
	if in.Name == "" || utf8.RuneCountInString(in.Name) > 100 {
		return in, invalid("name must be 1 to 100 characters")
	}
	if utf8.RuneCountInString(in.Description) > 1000 {
		return in, invalid("description is longer than 1000 characters")
	}
	return in, nil
}

func projectNames(names []string) ([]string, error) {
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || utf8.RuneCountInString(n) > 200 {
			return nil, invalid("a project name must be 1 to 200 characters")
		}
		seen[n] = true
	}
	return sortedKeys(seen), nil
}

func teams(ctx context.Context, q querier, tenantID uuid.UUID, id *uuid.UUID) ([]Team, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT t.team_id, t.name, t.description, t.member_group_id, COALESCE(mg.display_name, ''),
			t.approver_group_id, COALESCE(ag.display_name, ''),
			(SELECT COUNT(*) FROM team_projects tp WHERE tp.team_id = t.team_id), t.created_at, t.updated_at
		FROM project_teams t
		LEFT JOIN user_groups mg ON mg.group_id = t.member_group_id
		LEFT JOIN user_groups ag ON ag.group_id = t.approver_group_id
		WHERE t.tenant_id = $1 AND ($2::uuid IS NULL OR t.team_id = $2)
		ORDER BY lower(t.name)`, tenantID, id)
	if err != nil {
		return nil, fmt.Errorf("list teams: %w", err)
	}
	defer rows.Close()
	out := []Team{}
	for rows.Next() {
		var t Team
		var mg, ag uuid.NullUUID
		var mgName, agName string
		if err := rows.Scan(&t.ID, &t.Name, &t.Description, &mg, &mgName, &ag, &agName, &t.ProjectCount, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		if mg.Valid {
			t.Members = &Ref{ID: mg.UUID, Name: mgName}
		}
		if ag.Valid {
			t.Approvers = &Ref{ID: ag.UUID, Name: agName}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func team(ctx context.Context, q querier, tenantID, id uuid.UUID) (*Team, error) {
	list, err := teams(ctx, q, tenantID, &id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: team not found", ErrNotFound)
	}
	t := &list[0]
	err = q.QueryRowContext(ctx, `SELECT ARRAY(SELECT build_name FROM team_projects WHERE tenant_id = $1 AND team_id = $2 ORDER BY build_name)`,
		tenantID, id).Scan(pq.Array(&t.Projects))
	return t, err
}

// Teams lists the teams.
func (s *Store) Teams(ctx context.Context, tenantID uuid.UUID) ([]Team, error) {
	return teams(ctx, s.DB, tenantID, nil)
}

// Team returns a team with its projects.
func (s *Store) Team(ctx context.Context, tenantID, id uuid.UUID) (*Team, error) {
	return team(ctx, s.DB, tenantID, id)
}

// SaveTeam creates a team (id nil) or replaces its name, description and groups.
func (s *Store) SaveTeam(ctx context.Context, tenantID, actor uuid.UUID, id *uuid.UUID, in TeamInput) (*Team, error) {
	in, err := in.normalize()
	if err != nil {
		return nil, err
	}
	var out *Team
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := groupsExist(ctx, tx, tenantID, "the team", in.MemberGroupID, in.ApproverGroupID); err != nil {
			return err
		}
		var tid uuid.UUID
		if id == nil {
			err = tx.QueryRowContext(ctx, `INSERT INTO project_teams (tenant_id, name, description, member_group_id, approver_group_id, created_by)
				VALUES ($1, $2, $3, $4, $5, $6) RETURNING team_id`,
				tenantID, in.Name, in.Description, in.MemberGroupID, in.ApproverGroupID, nullUUID(actor)).Scan(&tid)
		} else {
			err = tx.QueryRowContext(ctx, `UPDATE project_teams SET name = $3, description = $4, member_group_id = $5,
				approver_group_id = $6, updated_at = now() WHERE tenant_id = $1 AND team_id = $2 RETURNING team_id`,
				tenantID, *id, in.Name, in.Description, in.MemberGroupID, in.ApproverGroupID).Scan(&tid)
		}
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: team not found", ErrNotFound)
		}
		if pqCode(err) == "23505" {
			return fmt.Errorf("%w: a team named %q already exists", ErrConflict, in.Name)
		}
		if err != nil {
			return err
		}
		out, err = team(ctx, tx, tenantID, tid)
		return err
	})
	return out, err
}

// DeleteTeam removes a team. Its projects stay, without a team.
func (s *Store) DeleteTeam(ctx context.Context, tenantID, id uuid.UUID) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM project_teams WHERE tenant_id = $1 AND team_id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(fmt.Errorf("%w: team not found", ErrNotFound), err)
	}
	return nil
}

// SetTeamProjects moves projects into the team, from another team if they are in
// one, and out of it. A project can be added before its first build.
func (s *Store) SetTeamProjects(ctx context.Context, tenantID, id uuid.UUID, in TeamProjectsInput) (*Team, error) {
	if n := len(in.Add) + len(in.Remove); n == 0 || n > maxTeamProjects {
		return nil, invalid("add or remove 1 to %d projects", maxTeamProjects)
	}
	add, err := projectNames(in.Add)
	if err != nil {
		return nil, err
	}
	remove, err := projectNames(in.Remove)
	if err != nil {
		return nil, err
	}
	var out *Team
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := team(ctx, tx, tenantID, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM team_projects WHERE tenant_id = $1 AND team_id = $2 AND build_name = ANY($3)`,
			tenantID, id, pq.Array(remove)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_projects (tenant_id, build_name, team_id)
			SELECT $1, n, $2 FROM unnest($3::text[]) n ORDER BY n
			ON CONFLICT (tenant_id, build_name) DO UPDATE SET team_id = EXCLUDED.team_id, added_at = now()
			WHERE team_projects.team_id <> EXCLUDED.team_id`, tenantID, id, pq.Array(add)); err != nil {
			return err
		}
		var err error
		out, err = team(ctx, tx, tenantID, id)
		return err
	})
	return out, err
}

// forProject returns the stage with the groups that count for a project: those of
// its team where the stage leaves the decision to the team. The SQL of
// AwaitingApproval says the same.
func (st *Stage) forProject(ctx context.Context, q querier, tenantID uuid.UUID, name string) (*Stage, error) {
	if !st.TeamApproves && !st.TeamPromotes {
		return st, nil
	}
	out := *st
	var members, approvers uuid.NullUUID
	var membersName, approversName string
	err := q.QueryRowContext(ctx, `SELECT t.member_group_id, COALESCE(mg.display_name, ''), ag.group_id, COALESCE(ag.display_name, '')
		FROM team_projects tp JOIN project_teams t ON t.team_id = tp.team_id
		LEFT JOIN user_groups mg ON mg.group_id = t.member_group_id
		LEFT JOIN user_groups ag ON ag.group_id = COALESCE(t.approver_group_id, t.member_group_id)
		WHERE tp.tenant_id = $1 AND tp.build_name = $2`, tenantID, name).Scan(&members, &membersName, &approvers, &approversName)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if st.TeamApproves && approvers.Valid {
		out.ApproverGroup = &Ref{ID: approvers.UUID, Name: approversName}
	}
	if st.TeamPromotes {
		if members.Valid {
			out.PromoterGroup = &Ref{ID: members.UUID, Name: membersName}
		}
		out.noPromoters = out.PromoterGroup == nil
	}
	return &out, nil
}
