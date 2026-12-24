-- Retention rules, retention runs, and erasure deadlines.
--
-- 1. Retention rules say which artifact versions may be deleted: older than
--    a number of days, beyond the newest N versions of each artifact, or
--    both. A rule in "report" mode only lists what it would delete; in
--    "delete" mode the daily run deletes it. Content under a legal hold, in
--    a product release or in a promoted build is never deleted.
CREATE TABLE retention_rules (
    rule_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name             VARCHAR(200) NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    enabled          BOOLEAN NOT NULL DEFAULT true,
    mode             VARCHAR(10) NOT NULL DEFAULT 'report' CHECK (mode IN ('report', 'delete')),
    -- What the rule looks at: one repository (NULL = all), artifact types
    -- (empty = all) and a name pattern (SQL LIKE with * as wildcard, '' = all).
    repository_id    UUID REFERENCES repositories(repository_id) ON DELETE CASCADE,
    artifact_types   TEXT[] NOT NULL DEFAULT '{}',
    name_pattern     VARCHAR(255) NOT NULL DEFAULT '',
    -- When a version may go: older than max_age_days, and/or not among the
    -- keep_latest newest versions of its name. At least one is set.
    max_age_days     INTEGER CHECK (max_age_days IS NULL OR max_age_days BETWEEN 1 AND 36500),
    keep_latest      INTEGER CHECK (keep_latest IS NULL OR keep_latest BETWEEN 1 AND 10000),
    -- Protections that a rule may relax (both on by default).
    protect_released BOOLEAN NOT NULL DEFAULT true,
    protect_promoted BOOLEAN NOT NULL DEFAULT true,
    -- A run deletes at most this many versions; the rest wait for the next run.
    max_deletions_per_run INTEGER NOT NULL DEFAULT 500 CHECK (max_deletions_per_run BETWEEN 1 AND 10000),
    created_by       UUID REFERENCES users(user_id) ON DELETE SET NULL,
    updated_by       UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_run_at      TIMESTAMPTZ,
    UNIQUE (tenant_id, name),
    CONSTRAINT retention_rule_has_condition CHECK (max_age_days IS NOT NULL OR keep_latest IS NOT NULL)
);
CREATE INDEX retention_rules_tenant ON retention_rules (tenant_id) WHERE enabled;

-- 2. Every evaluation of a rule, previews excluded, and what it did to each
--    version it looked at. Kept as the record of what retention deleted.
CREATE TABLE retention_runs (
    run_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    rule_id        UUID REFERENCES retention_rules(rule_id) ON DELETE SET NULL,
    rule_name      VARCHAR(200) NOT NULL,
    mode           VARCHAR(10) NOT NULL CHECK (mode IN ('report', 'delete')),
    trigger        VARCHAR(20) NOT NULL CHECK (trigger IN ('manual', 'scheduled')),
    triggered_by   UUID REFERENCES users(user_id) ON DELETE SET NULL,
    status         VARCHAR(20) NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed')),
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at    TIMESTAMPTZ,
    matched        INTEGER NOT NULL DEFAULT 0,
    deleted        INTEGER NOT NULL DEFAULT 0,
    bytes_freed    BIGINT NOT NULL DEFAULT 0,
    protected      INTEGER NOT NULL DEFAULT 0,
    failed         INTEGER NOT NULL DEFAULT 0,
    deferred       INTEGER NOT NULL DEFAULT 0,
    error          TEXT
);
CREATE INDEX retention_runs_tenant ON retention_runs (tenant_id, started_at DESC);
CREATE INDEX retention_runs_rule ON retention_runs (rule_id, started_at DESC);

CREATE TABLE retention_run_items (
    run_id        UUID NOT NULL REFERENCES retention_runs(run_id) ON DELETE CASCADE,
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    artifact_id   UUID NOT NULL,
    repository_id UUID,
    name          VARCHAR(500) NOT NULL,
    version       VARCHAR(255) NOT NULL,
    size          BIGINT NOT NULL DEFAULT 0,
    checksum      VARCHAR(255),
    outcome       VARCHAR(20) NOT NULL CHECK (outcome IN ('deleted', 'would_delete', 'protected', 'failed', 'deferred')),
    reason        TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, artifact_id)
);

-- 3. Erasure deadlines. GDPR Art. 12(3): answer within one month, which may
--    be extended once by up to two further months, with a reason.
ALTER TABLE data_erasure_requests
    ADD COLUMN due_at TIMESTAMP,
    ADD COLUMN deadline_extended_at TIMESTAMP,
    ADD COLUMN deadline_extended_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
    ADD COLUMN deadline_extension_reason TEXT,
    -- Stored content removed after the rows were deleted, and how many
    -- objects could not be removed (retried by the next purge).
    ADD COLUMN content_purged_at TIMESTAMP,
    ADD COLUMN content_purge_failures INTEGER NOT NULL DEFAULT 0;
UPDATE data_erasure_requests SET due_at = created_at + INTERVAL '1 month' WHERE due_at IS NULL;
ALTER TABLE data_erasure_requests ALTER COLUMN due_at SET DEFAULT (CURRENT_TIMESTAMP + INTERVAL '1 month');

ALTER TABLE erasure_audit DROP CONSTRAINT IF EXISTS erasure_audit_action_check;
ALTER TABLE erasure_audit ADD CONSTRAINT erasure_audit_action_check CHECK (action IN (
    'request_created', 'evaluation_started', 'evaluation_completed',
    'policy_checked', 'legal_hold_checked', 'approval_requested',
    'approved', 'rejected', 'scheduled', 'execution_started',
    'artifact_deleted', 'execution_completed', 'execution_failed',
    'certificate_issued', 'cancelled', 'verified',
    'deadline_extended', 'content_purged', 'personal_data_erased'
));
