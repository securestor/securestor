-- The lifecycle stages where a compliance policy applies. Empty: all of them.
ALTER TABLE compliance_policies ADD COLUMN stages TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE compliance_policy_versions ADD COLUMN stages TEXT[] NOT NULL DEFAULT '{}';
