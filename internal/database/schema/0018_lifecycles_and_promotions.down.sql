DROP TABLE IF EXISTS stage_views;
DROP TABLE IF EXISTS build_stages;
DROP TABLE IF EXISTS promotion_approvals;
DROP TABLE IF EXISTS promotions;
DROP FUNCTION IF EXISTS promotions_append_only();
DROP INDEX IF EXISTS builds_lifecycle;
ALTER TABLE builds DROP COLUMN IF EXISTS ci_attested;
ALTER TABLE builds DROP COLUMN IF EXISTS lifecycle_id;
DROP TABLE IF EXISTS lifecycle_stages;
DROP TABLE IF EXISTS lifecycles;
DELETE FROM ci_trust_policies WHERE provider NOT IN ('github', 'gitlab', 'generic');
ALTER TABLE ci_trust_policies DROP CONSTRAINT IF EXISTS ci_trust_policies_provider_check;
ALTER TABLE ci_trust_policies ADD CONSTRAINT ci_trust_policies_provider_check
    CHECK (provider IN ('github', 'gitlab', 'generic'));
