-- migrate:no-transaction
DROP INDEX CONCURRENTLY IF EXISTS idx_compliance_audits_artifact_latest;
