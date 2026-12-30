-- What a manufacturer tells its customers about a vulnerability or an incident, and when it did
-- (Cyber Resilience Act, Art. 14(8)). A notice belongs to a report or to an advisory. SecureStor does
-- not send it, and there is no place for the addresses of customers here.
CREATE TABLE customer_notices (
	notice_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	report_id UUID REFERENCES cra_reports(report_id) ON DELETE CASCADE,
	advisory_id UUID REFERENCES product_advisories(advisory_id) ON DELETE CASCADE,
	title TEXT NOT NULL,
	body TEXT NOT NULL,
	not_yet_reason TEXT, -- why nobody was informed so far
	informed_at TIMESTAMPTZ,
	channel VARCHAR(20) CHECK (channel IN ('email', 'portal', 'letter', 'phone', 'in_product', 'partner', 'other')),
	audience TEXT, -- how many or which customers
	recorded_by VARCHAR(255),
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	CHECK (num_nonnulls(report_id, advisory_id) = 1),
	CHECK (num_nonnulls(informed_at, channel, audience) IN (0, 3)),
	CHECK (informed_at IS NULL OR not_yet_reason IS NULL)
);
CREATE INDEX idx_customer_notices_tenant ON customer_notices(tenant_id);
CREATE INDEX idx_customer_notices_report ON customer_notices(report_id);
CREATE INDEX idx_customer_notices_advisory ON customer_notices(advisory_id);
