-- A tenant's public address for security advisories (a CSAF provider). No row: it was never switched on.
CREATE TABLE advisory_sites (
	tenant_id UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	name VARCHAR(255) NOT NULL UNIQUE, -- in the address, so it stays when the tenant is renamed
	enabled BOOLEAN NOT NULL DEFAULT FALSE,
	publisher TEXT NOT NULL,
	namespace TEXT NOT NULL, -- the publisher's website
	contact TEXT NOT NULL DEFAULT '',
	aggregators BOOLEAN NOT NULL DEFAULT FALSE, -- public directories of advisories may list and copy them
	private_key BYTEA NOT NULL, -- encrypted like the tenant's packages
	public_key TEXT NOT NULL,
	fingerprint VARCHAR(64) NOT NULL,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The version of an advisory that is on the public address. Only a version that was published
-- while the address was on gets there, never one from before.
CREATE TABLE public_advisories (
	advisory_id UUID PRIMARY KEY,
	version INTEGER NOT NULL,
	tenant_id UUID NOT NULL REFERENCES advisory_sites(tenant_id) ON DELETE CASCADE,
	title TEXT NOT NULL,
	summary TEXT NOT NULL,
	first_published_at TIMESTAMPTZ NOT NULL, -- its year is in the address
	published_at TIMESTAMPTZ NOT NULL,
	signature TEXT NOT NULL,
	FOREIGN KEY (advisory_id, version) REFERENCES product_advisory_versions(advisory_id, version) ON DELETE CASCADE
);
CREATE INDEX idx_public_advisories_tenant ON public_advisories(tenant_id);
