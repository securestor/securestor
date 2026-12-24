DROP TABLE IF EXISTS tenant_group_settings;
DELETE FROM user_groups WHERE source = 'sso';
ALTER TABLE user_groups DROP CONSTRAINT user_groups_source_check;
ALTER TABLE user_groups ADD CONSTRAINT user_groups_source_check CHECK (source IN ('scim', 'local'));
