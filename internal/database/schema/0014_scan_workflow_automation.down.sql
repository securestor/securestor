DROP TABLE IF EXISTS scan_workflow_trigger_runs;
DROP INDEX IF EXISTS idx_scan_workflows_due;
ALTER TABLE scan_workflows
    DROP COLUMN IF EXISTS vulnerability_data_at,
    DROP COLUMN IF EXISTS next_scheduled_at,
    DROP COLUMN IF EXISTS gates,
    DROP COLUMN IF EXISTS triggers;
