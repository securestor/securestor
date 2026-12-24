DELETE FROM super_admin_actions WHERE user_id IS NULL;
ALTER TABLE super_admin_actions DROP CONSTRAINT IF EXISTS super_admin_actions_user_id_fkey;
ALTER TABLE super_admin_actions ADD CONSTRAINT super_admin_actions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE;
ALTER TABLE super_admin_actions ALTER COLUMN user_id SET NOT NULL;
DROP TABLE IF EXISTS cluster_nodes;
DROP TABLE IF EXISTS license_usage_daily;
ALTER TABLE license_usage_metrics
    DROP COLUMN IF EXISTS current_storage_bytes,
    DROP COLUMN IF EXISTS peak_storage_bytes,
    DROP COLUMN IF EXISTS peak_repositories,
    ADD COLUMN IF NOT EXISTS tenants_usage_percent DECIMAL(5,2),
    ADD COLUMN IF NOT EXISTS nodes_usage_percent DECIMAL(5,2),
    ADD COLUMN IF NOT EXISTS storage_usage_percent DECIMAL(5,2),
    ADD COLUMN IF NOT EXISTS artifacts_usage_percent DECIMAL(5,2),
    ADD COLUMN IF NOT EXISTS tenants_limit_exceeded BOOLEAN DEFAULT false,
    ADD COLUMN IF NOT EXISTS nodes_limit_exceeded BOOLEAN DEFAULT false,
    ADD COLUMN IF NOT EXISTS storage_limit_exceeded BOOLEAN DEFAULT false,
    ADD COLUMN IF NOT EXISTS artifacts_limit_exceeded BOOLEAN DEFAULT false;
CREATE OR REPLACE VIEW active_licenses_with_usage AS
SELECT 
	l.license_id,
	l.license_key,
	l.customer_name,
	l.deployment_scope,
	l.feature_tier,
	l.status,
	l.issued_at,
	l.expires_at,
	l.max_tenants,
	l.max_nodes,
	l.max_storage_gb,
	l.max_artifacts,
	m.current_tenants,
	m.current_nodes,
	m.current_storage_gb,
	m.current_artifacts,
	m.tenants_usage_percent,
	m.nodes_usage_percent,
	m.storage_usage_percent,
	m.artifacts_usage_percent,
	m.tenants_limit_exceeded,
	m.nodes_limit_exceeded,
	m.storage_limit_exceeded,
	m.artifacts_limit_exceeded,
	EXTRACT(DAY FROM (l.expires_at - CURRENT_TIMESTAMP)) AS days_until_expiry,
	CASE 
		WHEN l.expires_at < CURRENT_TIMESTAMP THEN 'expired'
		WHEN l.expires_at < CURRENT_TIMESTAMP + INTERVAL '7 days' THEN 'expiring_soon'
		WHEN l.expires_at < CURRENT_TIMESTAMP + INTERVAL '30 days' THEN 'expiring_this_month'
		ELSE 'active'
	END AS expiry_status
FROM licenses l
LEFT JOIN license_usage_metrics m ON l.license_id = m.license_id
WHERE l.status IN ('active', 'expired');
ALTER TABLE license_notifications DROP CONSTRAINT IF EXISTS license_notifications_dismissed_by_fkey;
ALTER TABLE license_notifications ADD CONSTRAINT license_notifications_dismissed_by_fkey FOREIGN KEY (dismissed_by) REFERENCES users(user_id);
ALTER TABLE license_audit_log DROP CONSTRAINT IF EXISTS license_audit_log_tenant_id_fkey;
ALTER TABLE license_audit_log ADD CONSTRAINT license_audit_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id);
ALTER TABLE license_audit_log DROP CONSTRAINT IF EXISTS license_audit_log_user_id_fkey;
ALTER TABLE license_audit_log ADD CONSTRAINT license_audit_log_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(user_id);
ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_activated_by_fkey;
ALTER TABLE licenses ADD CONSTRAINT licenses_activated_by_fkey FOREIGN KEY (activated_by) REFERENCES users(user_id);
ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_created_by_fkey;
ALTER TABLE licenses ADD CONSTRAINT licenses_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(user_id);
DROP INDEX IF EXISTS uq_licenses_in_use;
ALTER TABLE licenses DROP COLUMN IF EXISTS superseded_at;
