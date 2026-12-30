-- Whether files are copied to the replication targets, and taking back copies made before.

-- 'inherit' follows the tenant's switch (tenant_replication_config.enable_replication_default).
-- The older column enable_replication was never read and says "off" for most repositories.
ALTER TABLE repositories ADD COLUMN copy_policy VARCHAR(10) NOT NULL DEFAULT 'inherit'
	CHECK (copy_policy IN ('inherit', 'never'));

-- One row while a file is being copied. It is written before the settings are read, so a
-- recall that starts after copying was turned off sees every copy still being made.
CREATE TABLE copies_in_progress (
	copy_id UUID PRIMARY KEY,
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	repository_id UUID, -- NULL: a file without a repository
	expires_at TIMESTAMPTZ NOT NULL -- of a server that stopped
);
CREATE INDEX idx_copies_in_progress_tenant ON copies_in_progress (tenant_id);

-- Removal of all copies of a tenant or of one repository.
CREATE TABLE copy_recalls (
	recall_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	repository_id UUID, -- NULL: the whole tenant. No reference: the record outlives the repository
	repository_name TEXT NOT NULL DEFAULT '',
	state VARCHAR(10) NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'cancelled')),
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	lease_until TIMESTAMPTZ, -- a server is removing copies now
	targets JSONB NOT NULL DEFAULT '[]',
	waiting_for TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	finished_at TIMESTAMPTZ,
	receipt BYTEA
);
CREATE UNIQUE INDEX idx_copy_recalls_open ON copy_recalls
	(tenant_id, COALESCE(repository_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE state = 'open';
CREATE INDEX idx_copy_recalls_tenant ON copy_recalls (tenant_id, created_at DESC);
