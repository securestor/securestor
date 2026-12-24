-- Groups (provisioned by SCIM or created by admins), per-repository
-- permissions, virtual repositories and SCIM bearer tokens.

-- Users provisioned by an identity provider carry its id for that user.
ALTER TABLE users ADD COLUMN external_id VARCHAR(255);
CREATE UNIQUE INDEX users_tenant_external_id ON users (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE user_groups (
    group_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    display_name VARCHAR(255) NOT NULL,
    external_id  VARCHAR(255),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, display_name)
);
CREATE UNIQUE INDEX user_groups_tenant_external_id ON user_groups (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE user_group_members (
    group_id  UUID NOT NULL REFERENCES user_groups(group_id) ON DELETE CASCADE,
    user_id   UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    added_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX user_group_members_user ON user_group_members (user_id);

-- A repository with no rows here follows the tenant-wide roles. Once it has
-- at least one row it is restricted: apart from tenant admins, only the
-- listed users and groups can use it, at most at the level granted
-- (1 read, 2 write, 3 manage), and never above their tenant role.
CREATE TABLE repository_permissions (
    permission_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
    subject_type  VARCHAR(10) NOT NULL CHECK (subject_type IN ('user', 'group')),
    subject_id    UUID NOT NULL,
    level         SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 3),
    created_by    UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (repository_id, subject_type, subject_id)
);
CREATE INDEX repository_permissions_subject ON repository_permissions (subject_type, subject_id);

-- Virtual repositories: an ordered list of member repositories of the same
-- package type, read as one. Writes go to the deploy repository, if set.
ALTER TABLE repositories ADD COLUMN deploy_repository_id UUID REFERENCES repositories(repository_id) ON DELETE SET NULL;

CREATE TABLE virtual_repository_members (
    tenant_id  UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    virtual_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
    member_id  UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
    position   INTEGER NOT NULL,
    PRIMARY KEY (virtual_id, member_id),
    UNIQUE (virtual_id, position),
    CHECK (virtual_id <> member_id)
);
CREATE INDEX virtual_repository_members_member ON virtual_repository_members (member_id);

-- SCIM provisioning tokens: only the SHA-256 of the token is kept.
CREATE TABLE scim_tokens (
    token_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name         VARCHAR(255) NOT NULL,
    token_hash   BYTEA NOT NULL UNIQUE,
    created_by   UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX scim_tokens_tenant ON scim_tokens (tenant_id);
