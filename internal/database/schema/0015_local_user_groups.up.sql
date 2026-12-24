-- Groups can now be created by tenant administrators in SecureStor as well as
-- provisioned by an identity provider over SCIM. Until now only SCIM created
-- groups, so existing rows are 'scim'. SCIM-provisioned groups are changed
-- only by the identity provider; 'local' groups are managed in SecureStor.
ALTER TABLE user_groups
    ADD COLUMN source VARCHAR(10) NOT NULL DEFAULT 'scim'
    CHECK (source IN ('scim', 'local'));
