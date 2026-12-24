-- migrate:no-transaction
-- The artifact list pages a tenant's artifacts newest first
-- (WHERE tenant_id = $1 ORDER BY uploaded_at DESC, artifact_id DESC LIMIT n).
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_artifacts_tenant_uploaded
    ON artifacts (tenant_id, uploaded_at DESC, artifact_id DESC);
