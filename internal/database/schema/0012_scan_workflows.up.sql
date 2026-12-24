-- Tenant-defined scan workflows: which scanners run for which artifacts.
-- Replaces the configs/workflows.json file, which was shared by every tenant
-- and never used by the scan pipeline.
CREATE TABLE IF NOT EXISTS scan_workflows (
    workflow_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name        VARCHAR(100) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    enabled     BOOLEAN NOT NULL DEFAULT true,
    -- Lower runs first when several workflows match an artifact equally.
    priority    INTEGER NOT NULL DEFAULT 100 CHECK (priority BETWEEN 0 AND 1000),
    -- {"repository_ids": [...], "artifact_types": [...], "tags": [...]}; an empty list matches anything.
    scope       JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- [{"scanner": "...", "required": bool, "timeout_seconds": n, "when": {...}}]
    steps       JSONB NOT NULL,
    -- {"max_concurrency": n, "failure_policy": "continue" | "fail_on_required", "timeout_seconds": n}
    execution   JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Incremented on every change; updates must name the version they replace.
    version     INTEGER NOT NULL DEFAULT 1,
    created_by  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    updated_by  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

-- Resolving the workflow for a scan reads a tenant's enabled workflows.
CREATE INDEX IF NOT EXISTS idx_scan_workflows_tenant_enabled
    ON scan_workflows (tenant_id, priority) WHERE enabled;

-- Every saved version, so a scan can be traced to the exact definition it ran
-- and changes can be audited.
CREATE TABLE IF NOT EXISTS scan_workflow_versions (
    workflow_id UUID NOT NULL REFERENCES scan_workflows(workflow_id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    definition  JSONB NOT NULL,
    change_note TEXT NOT NULL DEFAULT '',
    changed_by  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (workflow_id, version)
);
