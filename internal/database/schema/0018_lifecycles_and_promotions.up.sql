-- Build promotion, phase 2: lifecycles of stages, promotions between them,
-- approvals, and stage views. See docs/design/BUILD_PROMOTION_ARCHITECTURE.md.

-- More CI systems can sign in (Bitbucket, Azure DevOps, Jenkins, CircleCI, Buildkite).
ALTER TABLE ci_trust_policies DROP CONSTRAINT IF EXISTS ci_trust_policies_provider_check;
ALTER TABLE ci_trust_policies ADD CONSTRAINT ci_trust_policies_provider_check
    CHECK (provider IN ('github', 'gitlab', 'bitbucket', 'azure_devops', 'jenkins', 'circleci', 'buildkite', 'generic'));

-- A lifecycle is the path builds of one product take, for example
-- nightly -> dev -> qa -> rc -> release.
CREATE TABLE lifecycles (
    lifecycle_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name         VARCHAR(100) NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    created_by   UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- A stage and the gate a build passes to enter it. Stages form a graph:
-- upstream names the stages a build must have reached first (all of them,
-- or any one); a stage without upstream stages is an entry stage.
CREATE TABLE lifecycle_stages (
    stage_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    lifecycle_id      UUID NOT NULL REFERENCES lifecycles(lifecycle_id) ON DELETE CASCADE,
    name              VARCHAR(50) NOT NULL,
    position          INTEGER NOT NULL DEFAULT 0,
    upstream          TEXT[] NOT NULL DEFAULT '{}',
    upstream_mode     VARCHAR(3) NOT NULL DEFAULT 'all' CHECK (upstream_mode IN ('all', 'any')),
    -- policy check requirements on every artifact: signature, sbom, provenance, ci
    requirements      TEXT[] NOT NULL DEFAULT '{}',
    min_soak_seconds  INTEGER NOT NULL DEFAULT 0 CHECK (min_soak_seconds BETWEEN 0 AND 7776000),
    approvals         INTEGER NOT NULL DEFAULT 0 CHECK (approvals BETWEEN 0 AND 5),
    approver_group_id UUID REFERENCES user_groups(group_id) ON DELETE SET NULL,
    -- who may ask for a promotion into this stage (null: developers and up)
    promoter_group_id UUID REFERENCES user_groups(group_id) ON DELETE SET NULL,
    separate_duties   BOOLEAN NOT NULL DEFAULT true,
    auto_promote      BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (lifecycle_id, name)
);

ALTER TABLE builds ADD COLUMN lifecycle_id UUID REFERENCES lifecycles(lifecycle_id) ON DELETE SET NULL;
-- Fields of a verified build that the CI identity token itself carried
-- (commit, ref, run_url); the others are as the pipeline stated them.
ALTER TABLE builds ADD COLUMN ci_attested TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX builds_lifecycle ON builds (tenant_id, lifecycle_id, started_at DESC) WHERE lifecycle_id IS NOT NULL;

-- Every request to move a build into a stage, and what became of it.
-- Append-only: rows are never deleted, and only a pending one changes,
-- once, to its outcome (enforced by the trigger below).
CREATE TABLE promotions (
    promotion_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    build_id        UUID NOT NULL REFERENCES builds(build_id),
    lifecycle_id    UUID NOT NULL REFERENCES lifecycles(lifecycle_id),
    stage_id        UUID NOT NULL REFERENCES lifecycle_stages(stage_id),
    kind            VARCHAR(10) NOT NULL CHECK (kind IN ('promote', 'override', 'rollback', 'auto')),
    status          VARCHAR(10) NOT NULL CHECK (status IN ('pending', 'promoted', 'failed', 'rejected', 'cancelled')),
    -- what a pending promotion waits for: approvals, checks, soak, build
    waiting_for     TEXT[] NOT NULL DEFAULT '{}',
    checks          JSONB NOT NULL DEFAULT '[]',
    reason          TEXT NOT NULL DEFAULT '',
    requested_by    UUID REFERENCES users(user_id) ON DELETE SET NULL,
    idempotency_key VARCHAR(100),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at      TIMESTAMPTZ,
    CHECK ((status = 'pending') = (decided_at IS NULL)),
    CHECK (kind NOT IN ('override', 'rollback') OR reason <> '')
);
CREATE INDEX promotions_stage ON promotions (tenant_id, stage_id, decided_at DESC) WHERE status = 'promoted';
CREATE INDEX promotions_build ON promotions (tenant_id, build_id, created_at DESC);
CREATE INDEX promotions_pending ON promotions (created_at) WHERE status = 'pending';
CREATE UNIQUE INDEX promotions_one_pending ON promotions (build_id, stage_id) WHERE status = 'pending';
CREATE UNIQUE INDEX promotions_idempotency ON promotions (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE FUNCTION promotions_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- Only a tenant being deleted takes its promotions with it.
        IF EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id) THEN
            RAISE EXCEPTION 'promotions are append-only';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'a decided promotion cannot change';
    END IF;
    IF NEW.promotion_id <> OLD.promotion_id OR NEW.build_id <> OLD.build_id OR NEW.stage_id <> OLD.stage_id
       OR NEW.kind <> OLD.kind OR NEW.requested_by IS DISTINCT FROM OLD.requested_by OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'only the outcome of a pending promotion can change';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER promotions_append_only BEFORE UPDATE OR DELETE ON promotions
    FOR EACH ROW EXECUTE FUNCTION promotions_append_only();

CREATE TABLE promotion_approvals (
    promotion_id UUID NOT NULL REFERENCES promotions(promotion_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    approver_id  UUID NOT NULL REFERENCES users(user_id),
    decision     VARCHAR(10) NOT NULL CHECK (decision IN ('approve', 'reject')),
    comment      TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (promotion_id, approver_id)
);

-- The stages each build has reached, with when it first got there.
CREATE TABLE build_stages (
    build_id     UUID NOT NULL REFERENCES builds(build_id) ON DELETE CASCADE,
    stage_id     UUID NOT NULL REFERENCES lifecycle_stages(stage_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    promotion_id UUID NOT NULL REFERENCES promotions(promotion_id),
    entered_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (build_id, stage_id)
);
CREATE INDEX build_stages_stage ON build_stages (stage_id);

-- A stage view is a virtual repository that serves only artifacts of
-- builds that reached its stage (or any stage after it).
CREATE TABLE stage_views (
    repository_id UUID PRIMARY KEY REFERENCES repositories(repository_id) ON DELETE CASCADE,
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    stage_id      UUID NOT NULL REFERENCES lifecycle_stages(stage_id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX stage_views_stage ON stage_views (stage_id);
