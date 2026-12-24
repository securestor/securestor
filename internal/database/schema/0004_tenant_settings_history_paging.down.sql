-- migrate:no-transaction
DROP INDEX CONCURRENTLY IF EXISTS idx_settings_changes_history_tenant_id_id;
