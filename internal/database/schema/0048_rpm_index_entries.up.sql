-- What the index of an RPM repository says about each package (gzip). A copy of what the
-- package contains: a missing entry is made again.
CREATE TABLE rpm_index_entries (
	artifact_id UUID PRIMARY KEY REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	checksum TEXT NOT NULL, -- of the package the entry was made from
	data BYTEA NOT NULL
);
CREATE INDEX idx_rpm_index_entries_tenant ON rpm_index_entries(tenant_id);
