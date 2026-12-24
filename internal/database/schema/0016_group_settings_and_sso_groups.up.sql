-- Groups can also be synced from the groups claim at SSO sign-in (source
-- 'sso') for organisations that use SSO without SCIM.
ALTER TABLE user_groups DROP CONSTRAINT user_groups_source_check;
ALTER TABLE user_groups ADD CONSTRAINT user_groups_source_check CHECK (source IN ('scim', 'local', 'sso'));

-- Per-organisation group settings.
--   local_groups: whether administrators may create and change local groups.
--     auto  - yes, until a SCIM token is active: then the identity provider
--             is the only source of groups
--     allow - always (mixed: identity-provider and local groups)
--     deny  - never
--   sso_group_sync: sync the groups claim into groups at each SSO sign-in.
--     Ignored while a SCIM token is active (SCIM is authoritative).
CREATE TABLE tenant_group_settings (
    tenant_id      UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    local_groups   VARCHAR(10) NOT NULL DEFAULT 'auto' CHECK (local_groups IN ('auto', 'allow', 'deny')),
    sso_group_sync BOOLEAN NOT NULL DEFAULT false,
    updated_by     UUID REFERENCES users(user_id) ON DELETE SET NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
