-- When the SBOM of an artifact was last matched against new vulnerability data
-- without scanning the artifact again (internal/service/sbom_recheck.go).
CREATE TABLE sbom_checks (
    artifact_id   UUID PRIMARY KEY REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- What was checked: another scan, SBOM or newer data makes a check due
    scan_id       UUID,
    sbom_sha256   TEXT NOT NULL DEFAULT '',
    data_built_at TIMESTAMPTZ,
    checked_at    TIMESTAMPTZ, -- NULL: not checked, because the artifact's scans do not use Grype
    -- Findings people were told about, so that nobody is told twice
    reported      TEXT[] NOT NULL DEFAULT '{}',
    failed_at     TIMESTAMPTZ, -- the last attempt failed
    error         TEXT
);
CREATE INDEX idx_sbom_checks_tenant ON sbom_checks(tenant_id);
