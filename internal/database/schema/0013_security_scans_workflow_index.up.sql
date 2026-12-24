-- migrate:no-transaction
-- Workflow statistics count the tenant's scans that ran a workflow.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_scans_workflow
    ON security_scans (tenant_id, (metadata->>'workflow_id'), started_at)
    WHERE metadata ? 'workflow_id';
