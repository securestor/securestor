CREATE INDEX build_stages_stage ON build_stages (stage_id);
DROP INDEX build_stages_entered;
DROP INDEX build_stages_promotion;
ALTER TABLE promotions DROP COLUMN checked_at;
DROP TABLE stage_current_builds;
