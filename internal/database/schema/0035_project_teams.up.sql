-- A team owns projects (build names). A lifecycle that many teams share can leave
-- a stage's approvals, and who may promote, to the project's team.
CREATE TABLE project_teams (
    team_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name              VARCHAR(100) NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    -- who promotes the team's projects and rolls them back
    member_group_id   UUID REFERENCES user_groups(group_id) ON DELETE SET NULL,
    -- who approves their promotions (null: the members)
    approver_group_id UUID REFERENCES user_groups(group_id) ON DELETE SET NULL,
    created_by        UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX project_teams_name ON project_teams (tenant_id, lower(name));

-- A project is in one team at most.
CREATE TABLE team_projects (
    tenant_id  UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    build_name VARCHAR(200) NOT NULL,
    team_id    UUID NOT NULL REFERENCES project_teams(team_id) ON DELETE CASCADE,
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, build_name)
);
CREATE INDEX team_projects_team ON team_projects (team_id);

ALTER TABLE lifecycle_stages
    -- the project's team approves; without a team, approver_group_id
    ADD COLUMN team_approves BOOLEAN NOT NULL DEFAULT false,
    -- only the project's team promotes; without a team, promoter_group_id or nobody
    ADD COLUMN team_promotes BOOLEAN NOT NULL DEFAULT false;
