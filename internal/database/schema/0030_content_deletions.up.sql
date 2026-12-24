-- Stored files to remove. A row is written in the transaction that deletes the
-- records pointing at the file, and goes away when the file and its copies on
-- the replication nodes are gone; until then the removal is tried again.
CREATE TABLE content_deletions (
    id                 BIGSERIAL PRIMARY KEY,
    tenant_id          UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    repository_id      UUID NOT NULL,             -- no reference: it may be deleted
    storage_id         TEXT NOT NULL DEFAULT '',  -- '' is everything of the repository
    artifact_id        UUID,
    erasure_request_id UUID,
    attempts           INTEGER NOT NULL DEFAULT 0,
    last_error         TEXT,
    next_attempt_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, repository_id, storage_id)
);
CREATE INDEX idx_content_deletions_due ON content_deletions (next_attempt_at);
CREATE INDEX idx_content_deletions_erasure ON content_deletions (erasure_request_id) WHERE erasure_request_id IS NOT NULL;

-- The path a local node was at when its marker file (.securestor-node) was
-- written there. If the file is missing later, the disk is not mounted and
-- nothing can be said to be deleted from it.
ALTER TABLE replication_nodes ADD COLUMN marked_path TEXT;
