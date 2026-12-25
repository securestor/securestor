package promotion

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

// Project is everything built under one build name, and where it is in its
// lifecycle: the lifecycle of its newest build.
type Project struct {
	Name        string         `json:"name"`
	Team        *Ref           `json:"team,omitempty"`
	LifecycleID uuid.UUID      `json:"lifecycle_id"`
	Lifecycle   string         `json:"lifecycle"`
	Latest      BuildRef       `json:"latest"`     // the newest build, whether promoted or not
	Stages      []ProjectStage `json:"stages"`     // every stage of the lifecycle, in order
	Waiting     int            `json:"waiting"`    // promotions waiting at its gates
	Unreleased  bool           `json:"unreleased"` // an earlier stage has a newer build than the last stage
	AtRisk      bool           `json:"at_risk"`    // a stage's current build does not pass its policy any more
}

// ProjectStage is a project's place in one stage.
type ProjectStage struct {
	ID      uuid.UUID  `json:"id"`
	Name    string     `json:"name"`
	Current *BuildRef  `json:"current,omitempty"`
	Since   *time.Time `json:"since,omitempty"`
	Waiting int        `json:"waiting"` // promotions waiting at its gate
	// AtRiskSince is set while the current build does not pass the stage's policy any more.
	AtRiskSince *time.Time `json:"at_risk_since,omitempty"`
}

// Project filters.
const (
	ProjectsWaiting    = "waiting"    // a promotion waits at a gate
	ProjectsUnreleased = "unreleased" // a newer build has not reached the last stage
	ProjectsUnassigned = "unassigned" // the project is in no team
	ProjectsAtRisk     = "at_risk"    // a stage's current build does not pass its policy any more

	maxProjectPage = 100
)

// ProjectQuery selects projects.
type ProjectQuery struct {
	Search    string // part of the name, in any case
	Lifecycle string // name or ID
	Status    string // one of the filters above or empty
	Team      *uuid.UUID
	Limit     int
	Offset    int
}

// ProjectPage is a page of projects, the latest activity first.
type ProjectPage struct {
	Projects []Project `json:"projects"`
	Total    int       `json:"total"`
}

// projectsCTE finds the projects of a tenant ($1) and their state. The names come
// from the index on (tenant, name), one step per name, so the cost follows the number
// of projects and not the number of builds.
const projectsCTE = `
	WITH RECURSIVE names AS (
		(SELECT name FROM builds WHERE tenant_id = $1 ORDER BY name LIMIT 1)
		UNION ALL
		SELECT (SELECT b.name FROM builds b WHERE b.tenant_id = $1 AND b.name > n.name ORDER BY b.name LIMIT 1)
		FROM names n WHERE n.name IS NOT NULL
	), waiting AS (
		SELECT b.name, p.lifecycle_id, COUNT(*) AS n
		FROM promotions p JOIN builds b ON b.build_id = p.build_id
		WHERE p.tenant_id = $1 AND p.status = 'pending' GROUP BY b.name, p.lifecycle_id
	), risk AS (
		SELECT DISTINCT c.build_name AS name, s.lifecycle_id FROM stage_build_checks k
		JOIN stage_current_builds c ON c.stage_id = k.stage_id AND c.build_id = k.build_id
		JOIN lifecycle_stages s ON s.stage_id = k.stage_id
		WHERE k.tenant_id = $1 AND k.at_risk_since IS NOT NULL
	), projects AS (
		SELECT l.*, lc.name AS lifecycle, COALESCE(w.n, 0) AS waiting, t.team_id, t.name AS team, r.name IS NOT NULL AS at_risk,
			-- the newest build in any stage is not the one in the last stage
			COALESCE((SELECT s.position <> (SELECT MAX(position) FROM lifecycle_stages WHERE lifecycle_id = l.lifecycle_id)
				FROM stage_current_builds c
				JOIN lifecycle_stages s ON s.stage_id = c.stage_id
				JOIN builds cb ON cb.build_id = c.build_id
				WHERE c.tenant_id = $1 AND c.build_name = l.name AND s.lifecycle_id = l.lifecycle_id
				ORDER BY cb.started_at DESC, s.position DESC LIMIT 1), false) AS unreleased
		FROM names n
		CROSS JOIN LATERAL (
			SELECT b.name, b.lifecycle_id, b.build_id, b.number, COALESCE(b.version, '') AS version, b.status, b.ci_verified, b.started_at
			FROM builds b WHERE b.tenant_id = $1 AND b.name = n.name AND b.lifecycle_id IS NOT NULL
			ORDER BY b.started_at DESC LIMIT 1) l
		JOIN lifecycles lc ON lc.lifecycle_id = l.lifecycle_id
		LEFT JOIN waiting w ON w.name = l.name AND w.lifecycle_id = l.lifecycle_id
		LEFT JOIN risk r ON r.name = l.name AND r.lifecycle_id = l.lifecycle_id
		LEFT JOIN team_projects tp ON tp.tenant_id = $1 AND tp.build_name = l.name
		LEFT JOIN project_teams t ON t.team_id = tp.team_id
		WHERE n.name IS NOT NULL
	), matching AS (
		SELECT * FROM projects
		WHERE ($2 = '' OR strpos(lower(name), lower($2)) > 0)
			AND ($3 = '' OR lifecycle = $3 OR lifecycle_id::text = $3)
			AND ($4 <> 'waiting' OR waiting > 0)
			AND ($4 <> 'unreleased' OR unreleased)
			AND ($4 <> 'unassigned' OR team_id IS NULL)
			AND ($4 <> 'at_risk' OR at_risk)
			AND ($7::uuid IS NULL OR team_id = $7)
	)`

// Projects lists the projects that follow a lifecycle and where each one is.
func (s *Store) Projects(ctx context.Context, tenantID uuid.UUID, q ProjectQuery) (*ProjectPage, error) {
	q.Search = strings.TrimSpace(q.Search)
	if utf8.RuneCountInString(q.Search) > 200 {
		return nil, invalid("q is longer than 200 characters")
	}
	switch q.Status {
	case "", ProjectsWaiting, ProjectsUnreleased, ProjectsUnassigned, ProjectsAtRisk:
	default:
		return nil, invalid("status must be %s, %s, %s or %s", ProjectsWaiting, ProjectsUnreleased, ProjectsAtRisk, ProjectsUnassigned)
	}
	if q.Limit <= 0 || q.Limit > maxProjectPage {
		q.Limit = maxProjectPage
	}
	q.Offset = max(q.Offset, 0)
	page := &ProjectPage{Projects: []Project{}}
	// The count keeps its row when the page is past the end.
	rows, err := s.DB.QueryContext(ctx, projectsCTE+`
		SELECT t.total, m.name IS NOT NULL, COALESCE(m.name, ''), COALESCE(m.lifecycle_id, $1), COALESCE(m.lifecycle, ''),
			COALESCE(m.build_id, $1), COALESCE(m.number, ''), COALESCE(m.version, ''), COALESCE(m.status, ''),
			COALESCE(m.ci_verified, false), COALESCE(m.started_at, now()), COALESCE(m.waiting, 0), COALESCE(m.unreleased, false), COALESCE(m.at_risk, false),
			m.team_id, COALESCE(m.team, '')
		FROM (SELECT COUNT(*) AS total FROM matching) t
		LEFT JOIN (SELECT * FROM matching ORDER BY started_at DESC, name LIMIT $5 OFFSET $6) m ON true
		ORDER BY m.started_at DESC, m.name`,
		tenantID, q.Search, q.Lifecycle, q.Status, q.Limit, q.Offset, q.Team)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	for rows.Next() {
		p := Project{Stages: []ProjectStage{}}
		var found bool
		var teamID uuid.NullUUID
		var teamName string
		if err := rows.Scan(&page.Total, &found, &p.Name, &p.LifecycleID, &p.Lifecycle, &p.Latest.ID, &p.Latest.Number, &p.Latest.Version,
			&p.Latest.Status, &p.Latest.CIVerified, &p.Latest.StartedAt, &p.Waiting, &p.Unreleased, &p.AtRisk,
			&teamID, &teamName); err != nil {
			rows.Close()
			return nil, err
		}
		if found {
			p.Latest.Name = p.Name
			if teamID.Valid {
				p.Team = &Ref{ID: teamID.UUID, Name: teamName}
			}
			page.Projects = append(page.Projects, p)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return page, s.projectStages(ctx, tenantID, page.Projects)
}

// projectStages fills in the stages of the projects.
func (s *Store) projectStages(ctx context.Context, tenantID uuid.UUID, projects []Project) error {
	if len(projects) == 0 {
		return nil
	}
	index := map[string]int{}
	var names, lifecycles []string
	for i, p := range projects {
		index[p.Name] = i
		names = append(names, p.Name)
		lifecycles = append(lifecycles, p.LifecycleID.String())
	}
	rows, err := s.DB.QueryContext(ctx, `
		SELECT x.name, s.stage_id, s.name, c.since, (SELECT COUNT(*) FROM promotions p JOIN builds pb ON pb.build_id = p.build_id
				WHERE p.stage_id = s.stage_id AND p.status = 'pending' AND pb.name = x.name),
			b.build_id, COALESCE(b.number, ''), COALESCE(b.version, ''), COALESCE(b.status, ''), COALESCE(b.ci_verified, false), b.started_at, k.at_risk_since
		FROM unnest($2::text[], $3::uuid[]) AS x(name, lifecycle_id)
		JOIN lifecycle_stages s ON s.lifecycle_id = x.lifecycle_id AND s.tenant_id = $1
		LEFT JOIN stage_current_builds c ON c.stage_id = s.stage_id AND c.build_name = x.name
		LEFT JOIN builds b ON b.build_id = c.build_id
		LEFT JOIN stage_build_checks k ON k.stage_id = c.stage_id AND k.build_id = c.build_id
		ORDER BY x.name, s.position`, tenantID, pq.Array(names), pq.Array(lifecycles))
	if err != nil {
		return fmt.Errorf("stages of projects: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var st ProjectStage
		var b BuildRef
		var id uuid.NullUUID
		var started sql.NullTime
		if err := rows.Scan(&b.Name, &st.ID, &st.Name, &st.Since, &st.Waiting, &id, &b.Number, &b.Version, &b.Status, &b.CIVerified, &started, &st.AtRiskSince); err != nil {
			return err
		}
		p := &projects[index[b.Name]]
		if id.Valid {
			b.ID, b.StartedAt = id.UUID, started.Time
			st.Current = &b
		}
		p.Stages = append(p.Stages, st)
	}
	return rows.Err()
}
