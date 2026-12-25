-- Every saved state of a compliance policy, so that an auditor can read what
-- applied when, and why it changed.
ALTER TABLE compliance_policies ADD COLUMN version INTEGER NOT NULL DEFAULT 1;

-- policy_id has no foreign key: the history outlives a deleted policy.
CREATE TABLE compliance_policy_versions (
    policy_id            UUID NOT NULL,
    version              INTEGER NOT NULL,
    tenant_id            UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name                 VARCHAR(255) NOT NULL,
    type                 VARCHAR(100) NOT NULL,
    status               VARCHAR(50) NOT NULL,
    rules                TEXT NOT NULL,
    region               VARCHAR(10) NOT NULL,
    description          TEXT NOT NULL,
    change_justification TEXT NOT NULL,
    change_summary       TEXT NOT NULL,
    breaking_change      BOOLEAN NOT NULL,
    tags                 TEXT[] NOT NULL,
    changed_by           UUID REFERENCES users(user_id) ON DELETE SET NULL,
    changed_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (policy_id, version)
);
CREATE INDEX compliance_policy_versions_tenant ON compliance_policy_versions (tenant_id);

-- What was saved before this version: the current state is all there is.
INSERT INTO compliance_policy_versions
SELECT policy_id, 1, tenant_id, name, type, COALESCE(status, 'draft'), COALESCE(rules, ''), COALESCE(region, ''), COALESCE(description, ''),
       COALESCE(change_justification, ''), COALESCE(change_summary, ''), breaking_change, tags, created_by, COALESCE(updated_at, created_at, now())
FROM compliance_policies;
