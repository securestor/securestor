-- Record why a compliance policy was introduced, as a change record for
-- auditors (CRA Annex VII technical documentation, ISO/IEC 27001 A.8.32
-- change management). Constant defaults make these metadata-only changes.
ALTER TABLE compliance_policies
    ADD COLUMN IF NOT EXISTS change_justification TEXT,
    ADD COLUMN IF NOT EXISTS change_summary TEXT,
    ADD COLUMN IF NOT EXISTS breaking_change BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';
