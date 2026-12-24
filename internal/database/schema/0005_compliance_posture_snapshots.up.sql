-- One row per tenant and day with the result of the compliance overview's
-- controls, so the dashboard can show how the posture changed over time
-- without recomputing the past. Written when the overview is computed and by
-- the daily snapshot job; the last write of a day wins.
CREATE TABLE IF NOT EXISTS compliance_posture_snapshots (
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    day         DATE NOT NULL,
    passing     INTEGER NOT NULL DEFAULT 0,
    warning     INTEGER NOT NULL DEFAULT 0,
    failing     INTEGER NOT NULL DEFAULT 0,
    unknown     INTEGER NOT NULL DEFAULT 0,
    controls    JSONB NOT NULL DEFAULT '{}',
    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, day)
);
