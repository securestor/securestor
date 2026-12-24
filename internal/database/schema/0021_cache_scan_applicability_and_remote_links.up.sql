-- Remote proxy cache: say which cached items can be scanned, what kind of
-- content each one is, and which remote repositories served it.
--
-- Before this, every item the proxy cached (npm packuments, PyPI index pages,
-- Maven POMs, Docker manifests and layers) was recorded as scan 'pending',
-- but only package files are ever scanned, so the rest stayed pending forever.
-- And remote repositories showed 0 artifacts and 0 bytes: nothing tied a
-- cached item to the repository it was pulled through.

-- The backfills below cover every tenant: with strict tenant isolation and
-- no tenant set they would otherwise change nothing. LOCAL: this transaction only.
SET LOCAL app.bypass_rls = 'on';

-- 1. 'not_applicable': an item no scanner reads (indexes, metadata, layers).
--    The check was declared inline, so find it by what it checks.
DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT con.conname FROM pg_constraint con
        JOIN pg_class rel ON rel.oid = con.conrelid
        WHERE rel.relname = 'cached_artifacts' AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%scan_status%'
    LOOP
        EXECUTE format('ALTER TABLE cached_artifacts DROP CONSTRAINT %I', c.conname);
    END LOOP;
END $$;

ALTER TABLE cached_artifacts ADD CONSTRAINT cached_artifacts_scan_status_check CHECK (scan_status IN (
    'pending', 'queued', 'scanning', 'completed', 'failed', 'quarantined', 'not_applicable'
));

-- 2. What the item is: a package (what users count as an artifact), metadata
--    (indexes, packuments, POMs, checksums, manifests by digest) or a layer
--    (Docker blobs).
ALTER TABLE cached_artifacts ADD COLUMN IF NOT EXISTS content_kind VARCHAR(20) NOT NULL DEFAULT 'package';
ALTER TABLE cached_artifacts DROP CONSTRAINT IF EXISTS cached_artifacts_content_kind_check;
ALTER TABLE cached_artifacts ADD CONSTRAINT cached_artifacts_content_kind_check
    CHECK (content_kind IN ('package', 'metadata', 'layer'));

-- Classify existing rows the way the proxy now does (proxyContentKind).
UPDATE cached_artifacts SET content_kind = CASE
    WHEN artifact_type = 'docker' THEN CASE
        WHEN artifact_path LIKE '%/blobs/%' THEN 'layer'
        WHEN artifact_path LIKE '%/manifests/sha256:%' THEN 'metadata'
        WHEN artifact_path LIKE '%/manifests/%' THEN 'package'
        ELSE 'metadata' END
    WHEN artifact_path ~ '\.(jar|war|ear|aar|whl|tgz|zip|egg|gem|nupkg|crate)$'
      OR artifact_path ~ '\.tar\.(gz|bz2|xz)$' THEN 'package'
    ELSE 'metadata'
END;

-- Items no scanner reads are not waiting for a scan (proxyScanApplicable).
UPDATE cached_artifacts SET scan_status = 'not_applicable'
WHERE (scan_status IS NULL OR scan_status IN ('pending', 'queued'))
  AND NOT (artifact_type <> 'docker' AND content_kind = 'package'
           AND (artifact_path ~ '\.(jar|war|whl|tgz|zip)$' OR artifact_path ~ '\.tar\.gz$'));

-- 3. Which remote repositories served a cached item. The cache is keyed per
--    tenant and upstream path, so two remote repositories of one format share
--    an item; each gets its own link.
CREATE TABLE IF NOT EXISTS cached_artifact_repositories (
    cached_artifact_id UUID NOT NULL REFERENCES cached_artifacts(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    first_served_at TIMESTAMP NOT NULL DEFAULT NOW(),
    last_served_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (cached_artifact_id, repository_id)
);
CREATE INDEX IF NOT EXISTS idx_cached_artifact_repositories_repo
    ON cached_artifact_repositories(repository_id, tenant_id);

-- Existing items carry no repository. Where a tenant has exactly one remote
-- repository of a format, everything it cached of that format came through
-- that repository or the format's proxy endpoint: link it there.
INSERT INTO cached_artifact_repositories (cached_artifact_id, repository_id, tenant_id, first_served_at, last_served_at)
SELECT ca.id, r.repository_id, ca.tenant_id,
       COALESCE(ca.created_at, NOW()), COALESCE(ca.last_accessed, ca.created_at, NOW())
FROM cached_artifacts ca
JOIN repositories r ON r.tenant_id = ca.tenant_id AND lower(r.type) = ca.artifact_type
WHERE (lower(COALESCE(r.settings->>'repository_type', '')) IN ('remote', 'proxy')
       OR (COALESCE(r.settings->>'repository_type', '') = '' AND COALESCE(r.remote_url, '') <> ''))
  AND (SELECT COUNT(*) FROM repositories r2
       WHERE r2.tenant_id = r.tenant_id AND lower(r2.type) = lower(r.type)
         AND (lower(COALESCE(r2.settings->>'repository_type', '')) IN ('remote', 'proxy')
              OR (COALESCE(r2.settings->>'repository_type', '') = '' AND COALESCE(r2.remote_url, '') <> ''))) = 1
ON CONFLICT DO NOTHING;
