-- Scan workflow triggers (scheduled and new-vulnerability-data rescans) and
-- gates (download and promotion). scan_workflows is new and small, so these
-- changes run inside the migration's transaction.
ALTER TABLE scan_workflows
    ADD COLUMN IF NOT EXISTS triggers JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS gates JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- When the schedule next runs; NULL when the workflow has no schedule.
    ADD COLUMN IF NOT EXISTS next_scheduled_at TIMESTAMPTZ,
    -- Build time of the vulnerability data the workflow's artifacts were last
    -- rescanned for; NULL until the first update is seen.
    ADD COLUMN IF NOT EXISTS vulnerability_data_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_scan_workflows_due
    ON scan_workflows (next_scheduled_at) WHERE enabled AND next_scheduled_at IS NOT NULL;

-- One row per trigger run, for the workflow's history.
CREATE TABLE IF NOT EXISTS scan_workflow_trigger_runs (
    run_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workflow_id      UUID NOT NULL REFERENCES scan_workflows(workflow_id) ON DELETE CASCADE,
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    workflow_version INTEGER NOT NULL,
    trigger          VARCHAR(32) NOT NULL CHECK (trigger IN ('schedule', 'vulnerability_data', 'manual')),
    started_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at      TIMESTAMPTZ,
    candidates       INTEGER NOT NULL DEFAULT 0,
    queued           INTEGER NOT NULL DEFAULT 0,
    skipped          INTEGER NOT NULL DEFAULT 0,
    status           VARCHAR(16) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'partial', 'failed')),
    detail           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_workflow_trigger_runs_workflow
    ON scan_workflow_trigger_runs (tenant_id, workflow_id, started_at DESC);
