-- The OpenPGP key that signs the package index of an APT repository. Clients
-- trust a repository by its key, so it stays the same for the repository's life.
CREATE TABLE repository_signing_keys (
	repository_id UUID PRIMARY KEY REFERENCES repositories(repository_id) ON DELETE CASCADE,
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	private_key BYTEA NOT NULL, -- encrypted like the repository's packages
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_repository_signing_keys_tenant ON repository_signing_keys(tenant_id);
