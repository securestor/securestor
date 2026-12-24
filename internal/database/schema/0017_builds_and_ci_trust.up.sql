-- CI service accounts: the identity a CI trust policy's tokens act as. They
-- never have a password, so nobody can sign in as one interactively.
ALTER TABLE users ADD COLUMN is_service_account BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD CONSTRAINT users_service_account_no_password
    CHECK (NOT is_service_account OR password_hash IS NULL);

-- CI trust policies: which CI identity tokens (OIDC) may sign in, and as whom.
CREATE TABLE ci_trust_policies (
    policy_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name              VARCHAR(100) NOT NULL,
    provider          VARCHAR(20) NOT NULL CHECK (provider IN ('github', 'gitlab', 'generic')),
    issuer            VARCHAR(500) NOT NULL,
    audience          VARCHAR(255) NOT NULL,
    -- claim name -> pattern ("*" matches any run of characters)
    claim_rules       JSONB NOT NULL,
    service_user_id   UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_ttl_seconds INTEGER NOT NULL DEFAULT 900 CHECK (token_ttl_seconds BETWEEN 60 AND 3600),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_by        UUID REFERENCES users(user_id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at      TIMESTAMPTZ,
    UNIQUE (tenant_id, name)
);
CREATE INDEX ci_trust_policies_issuer ON ci_trust_policies (tenant_id, issuer) WHERE enabled;

-- Every accepted CI token: who exchanged it, for which run. The issuer's
-- token id (jti) can be exchanged once.
CREATE TABLE ci_token_exchanges (
    exchange_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    policy_id        UUID REFERENCES ci_trust_policies(policy_id) ON DELETE SET NULL,
    issuer           VARCHAR(500) NOT NULL,
    subject          VARCHAR(500) NOT NULL,
    jti              VARCHAR(255),
    claims           JSONB NOT NULL,
    exchanged_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    token_expires_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX ci_token_exchanges_jti ON ci_token_exchanges (issuer, jti) WHERE jti IS NOT NULL;
CREATE INDEX ci_token_exchanges_tenant_time ON ci_token_exchanges (tenant_id, exchanged_at DESC);

-- Builds: what one CI run produced, and whether the run passed. A build is
-- "verified" when it was reported with a CI identity token, so its commit,
-- branch and run come from the CI system rather than from the caller.
CREATE TABLE builds (
    build_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name            VARCHAR(200) NOT NULL,
    number          VARCHAR(64) NOT NULL,
    version         VARCHAR(100),
    status          VARCHAR(12) NOT NULL DEFAULT 'running'
                    CHECK (status IN ('running', 'passed', 'failed', 'cancelled')),
    commit_sha      VARCHAR(64),
    ref             VARCHAR(255),
    run_url         VARCHAR(1000),
    ci_verified     BOOLEAN NOT NULL DEFAULT false,
    trust_policy_id UUID REFERENCES ci_trust_policies(policy_id) ON DELETE SET NULL,
    exchange_id     UUID REFERENCES ci_token_exchanges(exchange_id) ON DELETE SET NULL,
    ci_issuer       VARCHAR(500),
    ci_subject      VARCHAR(500),
    tests           JSONB,
    created_by      UUID REFERENCES users(user_id) ON DELETE SET NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name, number),
    CHECK ((status = 'running') = (finished_at IS NULL)),
    CHECK (NOT ci_verified OR (ci_issuer IS NOT NULL AND ci_subject IS NOT NULL))
);
CREATE INDEX builds_tenant_started ON builds (tenant_id, started_at DESC);
CREATE INDEX builds_tenant_name ON builds (tenant_id, name, started_at DESC);

CREATE TABLE build_artifacts (
    build_id    UUID NOT NULL REFERENCES builds(build_id) ON DELETE CASCADE,
    artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
    tenant_id   UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    added_by    UUID REFERENCES users(user_id) ON DELETE SET NULL,
    added_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (build_id, artifact_id)
);
CREATE INDEX build_artifacts_artifact ON build_artifacts (tenant_id, artifact_id);
