-- A stage can hand its builds on: to a product release (the CRA record) and to a
-- device update channel.
ALTER TABLE lifecycle_stages
    ADD COLUMN product_release BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN ota_channel VARCHAR(50) NOT NULL DEFAULT '',
    -- the share of devices a new rollout starts with; 0: an administrator starts it
    ADD COLUMN ota_start_percentage INTEGER NOT NULL DEFAULT 0 CHECK (ota_start_percentage BETWEEN 0 AND 100);

-- Which product a project (build name) is part of: one at most.
CREATE TABLE product_projects (
    tenant_id  UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    build_name VARCHAR(200) NOT NULL,
    product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
    added_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, build_name)
);
CREATE INDEX product_projects_product ON product_projects (product_id);

-- The builds a product release was made from.
CREATE TABLE product_release_builds (
    release_id   UUID NOT NULL REFERENCES product_releases(release_id) ON DELETE CASCADE,
    build_id     UUID NOT NULL REFERENCES builds(build_id) ON DELETE CASCADE,
    tenant_id    UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    promotion_id UUID REFERENCES promotions(promotion_id) ON DELETE SET NULL,
    added_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (release_id, build_id)
);
CREATE INDEX product_release_builds_build ON product_release_builds (build_id);
CREATE INDEX product_release_builds_tenant ON product_release_builds (tenant_id);

-- The promotion that made a rollout. A file whose rollout was rolled back can be
-- released again, so only the other rollouts of a file are unique.
ALTER TABLE ota_releases ADD COLUMN promotion_id UUID REFERENCES promotions(promotion_id) ON DELETE SET NULL;
CREATE INDEX ota_releases_promotion ON ota_releases (promotion_id) WHERE promotion_id IS NOT NULL;
ALTER TABLE ota_releases DROP CONSTRAINT IF EXISTS ota_releases_artifact_id_channel_target_group_key;
CREATE UNIQUE INDEX ota_releases_one_per_file ON ota_releases (artifact_id, channel, target_group) WHERE status <> 'rolled_back';

-- What is still to be handed on, and how it went. Written with the promotion or
-- rollback, so that nothing is lost when the server stops in between.
CREATE TABLE stage_publications (
    stage_id    UUID NOT NULL REFERENCES lifecycle_stages(stage_id) ON DELETE CASCADE,
    build_name  VARCHAR(200) NOT NULL,
    kind        VARCHAR(20) NOT NULL CHECK (kind IN ('product', 'rollout')),
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    status      VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'done', 'skipped', 'failed')),
    detail      TEXT NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    next_try_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (stage_id, build_name, kind)
);
CREATE INDEX stage_publications_due ON stage_publications (next_try_at) WHERE status IN ('pending', 'failed');
CREATE INDEX stage_publications_tenant ON stage_publications (tenant_id);
