-- The backfills below cover every tenant: with strict tenant isolation and
-- no tenant set they would otherwise change nothing. LOCAL: this transaction only.
SET LOCAL app.bypass_rls = 'on';

DROP TABLE IF EXISTS cached_artifact_repositories;

ALTER TABLE cached_artifacts DROP CONSTRAINT IF EXISTS cached_artifacts_content_kind_check;
ALTER TABLE cached_artifacts DROP COLUMN IF EXISTS content_kind;

UPDATE cached_artifacts SET scan_status = 'pending' WHERE scan_status = 'not_applicable';
ALTER TABLE cached_artifacts DROP CONSTRAINT IF EXISTS cached_artifacts_scan_status_check;
ALTER TABLE cached_artifacts ADD CONSTRAINT cached_artifacts_scan_status_check CHECK (scan_status IN (
    'pending', 'queued', 'scanning', 'completed', 'failed', 'quarantined'
));
