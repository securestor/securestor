DROP TABLE stage_publications;
DROP INDEX ota_releases_one_per_file;
-- The earlier constraint allows one rollout per file: keep the newest.
DELETE FROM ota_releases o USING ota_releases n
    WHERE n.artifact_id = o.artifact_id AND n.channel = o.channel AND n.target_group = o.target_group
      AND (n.created_at, n.release_id) > (o.created_at, o.release_id);
ALTER TABLE ota_releases ADD CONSTRAINT ota_releases_artifact_id_channel_target_group_key UNIQUE (artifact_id, channel, target_group);
ALTER TABLE ota_releases DROP COLUMN promotion_id;
DROP TABLE product_release_builds;
DROP TABLE product_projects;
ALTER TABLE lifecycle_stages DROP COLUMN product_release, DROP COLUMN ota_channel, DROP COLUMN ota_start_percentage;
