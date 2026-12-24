DELETE FROM erasure_audit WHERE action IN ('deadline_extended', 'content_purged', 'personal_data_erased');
ALTER TABLE erasure_audit DROP CONSTRAINT IF EXISTS erasure_audit_action_check;
ALTER TABLE erasure_audit ADD CONSTRAINT erasure_audit_action_check CHECK (action IN (
    'request_created', 'evaluation_started', 'evaluation_completed',
    'policy_checked', 'legal_hold_checked', 'approval_requested',
    'approved', 'rejected', 'scheduled', 'execution_started',
    'artifact_deleted', 'execution_completed', 'execution_failed',
    'certificate_issued', 'cancelled', 'verified'
));

ALTER TABLE data_erasure_requests
    DROP COLUMN IF EXISTS content_purge_failures,
    DROP COLUMN IF EXISTS content_purged_at,
    DROP COLUMN IF EXISTS deadline_extension_reason,
    DROP COLUMN IF EXISTS deadline_extended_by,
    DROP COLUMN IF EXISTS deadline_extended_at,
    DROP COLUMN IF EXISTS due_at;

DROP TABLE IF EXISTS retention_run_items;
DROP TABLE IF EXISTS retention_runs;
DROP TABLE IF EXISTS retention_rules;
