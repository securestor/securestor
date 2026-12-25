-- Projects can share a lifecycle. A project is a build name ("payments"), and
-- each stage has a current build per project, not one for the whole lifecycle.
-- The rows follow from promotions and build_stages: every promotion and rollback
-- works them out again for its project (internal/promotion), in its transaction.
CREATE TABLE stage_current_builds (
    stage_id          UUID NOT NULL REFERENCES lifecycle_stages(stage_id) ON DELETE CASCADE,
    build_name        VARCHAR(200) NOT NULL,
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    build_id          UUID NOT NULL REFERENCES builds(build_id) ON DELETE CASCADE,
    -- where a rollback goes
    previous_build_id UUID REFERENCES builds(build_id) ON DELETE CASCADE,
    promotion_id      UUID NOT NULL REFERENCES promotions(promotion_id),
    since             TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (stage_id, build_name)
);
CREATE INDEX stage_current_builds_tenant ON stage_current_builds (tenant_id, build_name);
-- For the foreign keys: without them, removing a tenant reads the table once per build.
CREATE INDEX stage_current_builds_build ON stage_current_builds (build_id);
CREATE INDEX stage_current_builds_previous ON stage_current_builds (previous_build_id);
CREATE INDEX stage_current_builds_promotion ON stage_current_builds (promotion_id);
CREATE INDEX build_stages_promotion ON build_stages (promotion_id);

INSERT INTO stage_current_builds (stage_id, build_name, tenant_id, build_id, previous_build_id, promotion_id, since)
WITH ranked AS (
    SELECT p.stage_id, b.name, p.tenant_id, p.build_id, p.promotion_id, p.decided_at,
        row_number() OVER w AS n, first_value(p.build_id) OVER w AS current
    FROM promotions p
    JOIN builds b ON b.build_id = p.build_id
    JOIN build_stages bs ON bs.build_id = p.build_id AND bs.stage_id = p.stage_id
    WHERE p.status = 'promoted'
    WINDOW w AS (PARTITION BY p.stage_id, b.name ORDER BY p.decided_at DESC, p.created_at DESC)
), previous AS (
    SELECT DISTINCT ON (stage_id, name) stage_id, name, build_id
    FROM ranked WHERE build_id <> current ORDER BY stage_id, name, n
)
SELECT r.stage_id, r.name, r.tenant_id, r.build_id, v.build_id, r.promotion_id, r.decided_at
FROM ranked r LEFT JOIN previous v ON v.stage_id = r.stage_id AND v.name = r.name
WHERE r.n = 1;

-- When the gate of a pending promotion last ran: one that only waits for people
-- is looked at less often than one that waits for a scan or a soak time.
ALTER TABLE promotions ADD COLUMN checked_at TIMESTAMPTZ;

-- Builds that entered a stage lately, for automatic promotion.
CREATE INDEX build_stages_entered ON build_stages (stage_id, entered_at DESC);
DROP INDEX build_stages_stage;
