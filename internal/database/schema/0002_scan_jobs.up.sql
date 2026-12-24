-- Durable scan queue. A row exists while a scan waits for or holds a worker.
-- Workers on every replica claim rows with FOR UPDATE SKIP LOCKED and hold a
-- lease they renew while scanning; a row whose lease ran out (its worker
-- died) is claimed again, up to max_attempts times.
CREATE TABLE scan_jobs (
    scan_id      UUID PRIMARY KEY REFERENCES security_scans(scan_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    artifact_id  UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    priority     SMALLINT NOT NULL DEFAULT 2 CHECK (priority BETWEEN 0 AND 3), -- 0 critical .. 3 low
    timeout_seconds INTEGER NOT NULL DEFAULT 1800 CHECK (timeout_seconds > 0),
    attempts     INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
    run_after    TIMESTAMPTZ NOT NULL DEFAULT now(),
    locked_by    TEXT,
    locked_until TIMESTAMPTZ,
    last_error   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Waiting jobs in claim order.
CREATE INDEX scan_jobs_ready ON scan_jobs (priority, run_after) WHERE locked_by IS NULL;
-- Leased jobs, for lease expiry and the per-tenant running count.
CREATE INDEX scan_jobs_leased ON scan_jobs (tenant_id, locked_until) WHERE locked_by IS NOT NULL;
CREATE INDEX scan_jobs_tenant ON scan_jobs (tenant_id);
