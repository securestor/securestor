-- The manufacturer's own rating. Empty: the one from the vulnerability database.
ALTER TABLE product_advisory_versions ADD COLUMN cvss_vector TEXT NOT NULL DEFAULT '';
