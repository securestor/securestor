-- migrate:no-transaction
-- Evidence exports stream a tenant's audit log for a period
-- (WHERE tenant_id = $1 AND timestamp >= $2 AND timestamp < $3 ORDER BY timestamp).
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_audit_logs_tenant_timestamp
    ON audit_logs (tenant_id, timestamp);
