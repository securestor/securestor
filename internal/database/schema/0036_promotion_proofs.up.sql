-- The signed statement of each promotion that entered a stage (internal/promotion/proof).
-- document is TEXT: its SHA-256 is in the build's next proof, so its bytes must stay.
CREATE TABLE promotion_proofs (
    promotion_id UUID PRIMARY KEY REFERENCES promotions(promotion_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    document     TEXT NOT NULL,
    sha256       VARCHAR(64) NOT NULL,
    key_id       VARCHAR(64) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX promotion_proofs_tenant ON promotion_proofs (tenant_id);

CREATE FUNCTION promotion_proofs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    -- Only a tenant being deleted takes its proofs with it.
    IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'promotion proofs are append-only';
END $$;
CREATE TRIGGER promotion_proofs_append_only BEFORE UPDATE OR DELETE ON promotion_proofs
    FOR EACH ROW EXECUTE FUNCTION promotion_proofs_append_only();

-- Whether a stage's current build still meets the stage's policy. A build that no
-- longer does stays where it is and is marked at risk.
CREATE TABLE stage_build_checks (
    build_id      UUID NOT NULL REFERENCES builds(build_id) ON DELETE CASCADE,
    stage_id      UUID NOT NULL REFERENCES lifecycle_stages(stage_id) ON DELETE CASCADE,
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    -- the checks that fail now and did not when the build entered the stage
    problems      JSONB NOT NULL DEFAULT '[]',
    at_risk_since TIMESTAMPTZ,
    checked_at    TIMESTAMPTZ NOT NULL,
    -- the newest scan of its artifacts the check saw (security_scans has no time zone)
    last_scan     TIMESTAMP,
    PRIMARY KEY (build_id, stage_id)
);
CREATE INDEX stage_build_checks_stage ON stage_build_checks (stage_id);
CREATE INDEX stage_build_checks_tenant ON stage_build_checks (tenant_id);
