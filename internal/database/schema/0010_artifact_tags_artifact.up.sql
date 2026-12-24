-- migrate:no-transaction
-- The artifact list reads each artifact's tags (WHERE artifact_id = $1); the
-- unique (tenant_id, artifact_id, tag) index cannot serve that lookup.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_artifact_tags_artifact
    ON artifact_tags (artifact_id, tag);
