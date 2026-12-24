DROP POLICY IF EXISTS tenant_isolation ON air_gapped_imports;
ALTER TABLE air_gapped_imports NO FORCE ROW LEVEL SECURITY;
ALTER TABLE air_gapped_imports DISABLE ROW LEVEL SECURITY;
ALTER TABLE air_gapped_imports DROP COLUMN IF EXISTS tenant_id;
DROP POLICY IF EXISTS tenant_isolation ON air_gapped_bundles;
ALTER TABLE air_gapped_bundles NO FORCE ROW LEVEL SECURITY;
ALTER TABLE air_gapped_bundles DISABLE ROW LEVEL SECURITY;
ALTER TABLE air_gapped_bundles DROP COLUMN IF EXISTS tenant_id;
