-- migrate:no-transaction
DROP INDEX CONCURRENTLY IF EXISTS idx_artifacts_tenant_uploaded;
