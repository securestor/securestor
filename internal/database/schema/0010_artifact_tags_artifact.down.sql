-- migrate:no-transaction
DROP INDEX CONCURRENTLY IF EXISTS idx_artifact_tags_artifact;
