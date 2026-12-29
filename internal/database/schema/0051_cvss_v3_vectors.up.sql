-- An advisory with a CVSS 3 and a CVSS 4 vector kept only the newer one
ALTER TABLE vulndb_advisories ADD COLUMN cvss_v3_vector TEXT NOT NULL DEFAULT '';
UPDATE vulndb_advisories SET cvss_v3_vector = cvss_vector WHERE cvss_vector LIKE 'CVSS:3.%';
CREATE INDEX idx_vulndb_advisories_aliases ON vulndb_advisories USING gin (aliases);

-- The next update downloads everything, to fill in what is missing
UPDATE vulndb_sources SET last_full_at = NULL;
