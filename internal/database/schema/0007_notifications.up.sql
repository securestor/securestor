-- In-app notifications. Each event is fanned out to one row per recipient when
-- it is published, so reading a user's inbox, the unread count and marking
-- read are single-index operations on (user_id, ...) however many users or
-- events a tenant has.
CREATE TABLE IF NOT EXISTS notifications (
    notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    category        VARCHAR(32) NOT NULL,
    severity        VARCHAR(16) NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    title           VARCHAR(300) NOT NULL,
    message         TEXT NOT NULL DEFAULT '',
    link            VARCHAR(500),
    resource_type   VARCHAR(50),
    resource_id     VARCHAR(100),
    dedupe_key      VARCHAR(200),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    read_at         TIMESTAMPTZ
);

-- The inbox, newest first, and keyset paging on (created_at, notification_id).
CREATE INDEX IF NOT EXISTS idx_notifications_user_created
    ON notifications (user_id, created_at DESC, notification_id DESC);
-- The unread badge.
CREATE INDEX IF NOT EXISTS idx_notifications_user_unread
    ON notifications (user_id) WHERE read_at IS NULL;
-- Retention sweeps.
CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications (created_at);
-- The same event (for example the same CVE in the same artifact) reaches a
-- user once.
CREATE UNIQUE INDEX IF NOT EXISTS idx_notifications_user_dedupe
    ON notifications (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL;

-- What each user wants, per category: in the app, by e-mail, and the lowest
-- severity worth telling them about. A user with no row gets the defaults.
CREATE TABLE IF NOT EXISTS notification_preferences (
    user_id    UUID PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    tenant_id  UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    settings   JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
