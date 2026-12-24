-- migrate:no-transaction
-- Tenant settings history is read newest first, a page at a time
-- (WHERE tenant_id = $1 AND id < $2 ORDER BY id DESC): one index serves it.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_settings_changes_history_tenant_id_id
    ON tenant_settings_changes_history (tenant_id, id DESC);
