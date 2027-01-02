-- Messages already sent about the end of support for a product release
-- (internal/products/support_end.go). support_until is part of the key: if the
-- date is moved, the messages follow the new one.
CREATE TABLE support_end_messages (
    release_id    UUID NOT NULL REFERENCES product_releases(release_id) ON DELETE CASCADE,
    support_until DATE NOT NULL,
    days          INTEGER NOT NULL, -- before the end: 90, 30, 7 or 0
    tenant_id     UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    sent_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (release_id, support_until, days)
);
CREATE INDEX idx_support_end_messages_tenant ON support_end_messages(tenant_id);
