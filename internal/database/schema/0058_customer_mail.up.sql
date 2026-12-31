-- Who gets the messages to customers (see 0055) when SecureStor sends them, and what became
-- of each one. The address is in product_contacts only: deleting a contact deletes it.
CREATE TABLE product_contacts (
	contact_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	email VARCHAR(320) NOT NULL,
	name VARCHAR(255) NOT NULL DEFAULT '', -- the customer
	unsubscribe_token VARCHAR(64) NOT NULL UNIQUE, -- all that it can do is unsubscribe
	unsubscribed_at TIMESTAMPTZ,
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX idx_product_contacts_email ON product_contacts(product_id, lower(email));
CREATE INDEX idx_product_contacts_tenant ON product_contacts(tenant_id, lower(email));

CREATE TABLE customer_notice_deliveries (
	delivery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	notice_id UUID NOT NULL REFERENCES customer_notices(notice_id) ON DELETE CASCADE,
	contact_id UUID REFERENCES product_contacts(contact_id) ON DELETE SET NULL,
	state VARCHAR(10) NOT NULL DEFAULT 'waiting' CHECK (state IN ('waiting', 'sent', 'failed')),
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	error TEXT NOT NULL DEFAULT '', -- without the address
	requested_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	finished_at TIMESTAMPTZ,
	UNIQUE (notice_id, contact_id)
);
CREATE INDEX idx_customer_notice_deliveries_due ON customer_notice_deliveries(next_attempt_at) WHERE state = 'waiting';
CREATE INDEX idx_customer_notice_deliveries_tenant ON customer_notice_deliveries(tenant_id);
CREATE INDEX idx_customer_notice_deliveries_contact ON customer_notice_deliveries(contact_id);
