-- "Enforce SSO" was stored but had no effect. It turns password sign-in off
-- now. Where no administrator has an account that signs in through an enabled
-- provider, that would lock the tenant out, so the setting is turned off there.
-- LOCAL: this transaction only; with strict tenant isolation the update would
-- otherwise change nothing.
SET LOCAL app.bypass_rls = 'on';

UPDATE sso_providers e SET enforced = false, updated_at = CURRENT_TIMESTAMP
WHERE e.enforced AND NOT EXISTS (
    SELECT 1 FROM sso_user_mappings m
    JOIN sso_providers p ON p.provider_id = m.provider_id AND p.enabled AND p.provider_type IN ('oidc', 'saml')
    JOIN users u ON u.user_id = m.user_id AND u.is_active
    JOIN user_roles ur ON ur.user_id = u.user_id AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
    JOIN roles r ON r.role_id = ur.role_id AND r.name = 'admin'
    WHERE m.tenant_id = e.tenant_id);
