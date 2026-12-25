-- What an active compliance policy does when a build is promoted: record its
-- decision, warn, or block. Until now policies did nothing, so they only record.
ALTER TABLE compliance_policies ADD COLUMN enforcement VARCHAR(10) NOT NULL DEFAULT 'record'
    CHECK (enforcement IN ('record', 'warn', 'block'));
ALTER TABLE compliance_policy_versions ADD COLUMN enforcement VARCHAR(10) NOT NULL DEFAULT 'record';
