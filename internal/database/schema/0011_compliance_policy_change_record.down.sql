ALTER TABLE compliance_policies
    DROP COLUMN IF EXISTS tags,
    DROP COLUMN IF EXISTS breaking_change,
    DROP COLUMN IF EXISTS change_summary,
    DROP COLUMN IF EXISTS change_justification;
