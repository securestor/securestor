-- Transfer bundles name their owner in source_tenant and target_tenant (text),
-- so they never got the row-level security that tables with a tenant_id UUID
-- column get after each migration run. The owner is now also in such a column.
-- The database fills it in, so it cannot differ from the text and older
-- servers keep working during an upgrade. A value that is not a tenant ID
-- becomes the nil UUID: a NULL would be visible to every tenant.
ALTER TABLE air_gapped_bundles ADD COLUMN tenant_id UUID NOT NULL GENERATED ALWAYS AS (
    CASE WHEN source_tenant ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN source_tenant::uuid
         ELSE '00000000-0000-0000-0000-000000000000'::uuid END) STORED;

ALTER TABLE air_gapped_imports ADD COLUMN tenant_id UUID NOT NULL GENERATED ALWAYS AS (
    CASE WHEN target_tenant ~* '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN target_tenant::uuid
         ELSE '00000000-0000-0000-0000-000000000000'::uuid END) STORED;
