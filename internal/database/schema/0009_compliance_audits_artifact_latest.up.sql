-- migrate:no-transaction
-- The artifact list reads each artifact's latest compliance audit
-- (WHERE artifact_id = $1 ORDER BY audited_at DESC LIMIT 1).
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_compliance_audits_artifact_latest
    ON compliance_audits (artifact_id, audited_at DESC);
