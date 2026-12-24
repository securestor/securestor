-- 1. One license in use at a time.
--
-- Activating a license left the earlier ones 'active', so which one applied
-- depended on sort order. Replaced licenses are now 'inactive', with the time
-- they were replaced, and the database allows one license in use.
ALTER TABLE licenses ADD COLUMN IF NOT EXISTS superseded_at TIMESTAMP;

UPDATE licenses SET status = 'inactive', superseded_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
WHERE status IN ('active', 'expired')
  AND license_id <> (
      SELECT license_id FROM licenses WHERE status IN ('active', 'expired')
      ORDER BY activated_at DESC NULLS LAST, created_at DESC LIMIT 1);

CREATE UNIQUE INDEX uq_licenses_in_use ON licenses ((true)) WHERE status IN ('active', 'expired');

-- 2. License records name who acted. Those references must not stop a user or
-- a tenant from being deleted.
ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_created_by_fkey;
ALTER TABLE licenses ADD CONSTRAINT licenses_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(user_id) ON DELETE SET NULL;
ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_activated_by_fkey;
ALTER TABLE licenses ADD CONSTRAINT licenses_activated_by_fkey FOREIGN KEY (activated_by) REFERENCES users(user_id) ON DELETE SET NULL;
ALTER TABLE license_audit_log DROP CONSTRAINT IF EXISTS license_audit_log_user_id_fkey;
ALTER TABLE license_audit_log ADD CONSTRAINT license_audit_log_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL;
ALTER TABLE license_audit_log DROP CONSTRAINT IF EXISTS license_audit_log_tenant_id_fkey;
ALTER TABLE license_audit_log ADD CONSTRAINT license_audit_log_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE SET NULL;
ALTER TABLE license_notifications DROP CONSTRAINT IF EXISTS license_notifications_dismissed_by_fkey;
ALTER TABLE license_notifications ADD CONSTRAINT license_notifications_dismissed_by_fkey FOREIGN KEY (dismissed_by) REFERENCES users(user_id) ON DELETE SET NULL;

-- 3. Usage: exact bytes and the missing repository peak. Percentages are
-- worked out when they are read: the stored ones were DECIMAL(5,2), so from
-- 1000% on the whole update failed and usage stayed as it was. The view over
-- them was not used by SecureStor (and showed license keys).
DROP VIEW IF EXISTS active_licenses_with_usage;
ALTER TABLE license_usage_metrics
    ADD COLUMN IF NOT EXISTS current_storage_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS peak_storage_bytes BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS peak_repositories INTEGER NOT NULL DEFAULT 0,
    DROP COLUMN IF EXISTS tenants_usage_percent,
    DROP COLUMN IF EXISTS nodes_usage_percent,
    DROP COLUMN IF EXISTS storage_usage_percent,
    DROP COLUMN IF EXISTS artifacts_usage_percent,
    DROP COLUMN IF EXISTS tenants_limit_exceeded,
    DROP COLUMN IF EXISTS nodes_limit_exceeded,
    DROP COLUMN IF EXISTS storage_limit_exceeded,
    DROP COLUMN IF EXISTS artifacts_limit_exceeded;

-- Highest usage of each day, for trends and true-up reports. It belongs to
-- the installation, not to one license: it goes on when a license is replaced.
CREATE TABLE license_usage_daily (
    day           DATE PRIMARY KEY,
    license_id    UUID REFERENCES licenses(license_id) ON DELETE SET NULL,
    tenants       INTEGER NOT NULL,
    nodes         INTEGER NOT NULL,
    storage_bytes BIGINT NOT NULL,
    artifacts     BIGINT NOT NULL,
    users         INTEGER NOT NULL,
    repositories  INTEGER NOT NULL
);

-- 4. The running API servers. Each one renews its row; the license's node
-- count and the platform's infrastructure page read it.
CREATE TABLE IF NOT EXISTS cluster_nodes (
    node_id        UUID PRIMARY KEY,
    hostname       TEXT NOT NULL,
    version        TEXT NOT NULL DEFAULT '',
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cluster_nodes_heartbeat ON cluster_nodes (last_heartbeat);

-- 5. A tenant's status and is_active must agree. Editing a tenant could turn
-- is_active off alone: it looked suspended, but its users kept their access.
-- Those tenants are now suspended, as the administrator asked, except a
-- tenant with a platform administrator (nobody may be locked out by an upgrade).
UPDATE tenants t SET status = 'suspended', suspended_at = CURRENT_TIMESTAMP,
    suspension_reason = 'Marked inactive before suspension was part of the tenant lifecycle'
WHERE t.is_active = false AND COALESCE(t.status, 'active') = 'active'
  AND NOT EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = t.tenant_id AND u.is_super_admin AND u.is_active);
UPDATE tenants SET is_active = (COALESCE(status, 'active') = 'active')
WHERE is_active IS DISTINCT FROM (COALESCE(status, 'active') = 'active');

-- 6. Deleting an administrator's account deleted the record of what they did.
ALTER TABLE super_admin_actions ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE super_admin_actions DROP CONSTRAINT IF EXISTS super_admin_actions_user_id_fkey;
ALTER TABLE super_admin_actions ADD CONSTRAINT super_admin_actions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE SET NULL;
