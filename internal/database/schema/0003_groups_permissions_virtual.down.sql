DROP TABLE IF EXISTS scim_tokens;
DROP TABLE IF EXISTS virtual_repository_members;
ALTER TABLE repositories DROP COLUMN IF EXISTS deploy_repository_id;
DROP TABLE IF EXISTS repository_permissions;
DROP TABLE IF EXISTS user_group_members;
DROP TABLE IF EXISTS user_groups;
DROP INDEX IF EXISTS users_tenant_external_id;
ALTER TABLE users DROP COLUMN IF EXISTS external_id;
