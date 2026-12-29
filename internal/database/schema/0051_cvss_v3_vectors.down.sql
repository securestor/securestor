DROP INDEX IF EXISTS idx_vulndb_advisories_aliases;
ALTER TABLE vulndb_advisories DROP COLUMN IF EXISTS cvss_v3_vector;
