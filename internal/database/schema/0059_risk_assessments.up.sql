-- The cybersecurity risk assessment of a product (Cyber Resilience Act, Art. 13(2) to (4)),
-- one row for each version of it.
CREATE TABLE product_risk_assessments (
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	version INTEGER NOT NULL CHECK (version > 0),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	status VARCHAR(20) NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved')),
	revision INTEGER NOT NULL DEFAULT 1, -- counts the changes to a draft, so that nobody overwrites those of somebody else
	content TEXT NOT NULL,               -- JSON; as approved, byte for byte
	changes TEXT NOT NULL DEFAULT '',    -- since the version before
	sha256 CHAR(64),                     -- of content, once approved
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	updated_by VARCHAR(255),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	approved_by VARCHAR(255),
	approved_at TIMESTAMPTZ,
	PRIMARY KEY (product_id, version),
	CHECK ((status = 'approved') = (approved_at IS NOT NULL)),
	CHECK ((status = 'approved') = (sha256 IS NOT NULL))
);
-- One version at a time is being worked on.
CREATE UNIQUE INDEX idx_product_risk_assessments_open ON product_risk_assessments(product_id) WHERE status = 'draft';
CREATE INDEX idx_product_risk_assessments_tenant ON product_risk_assessments(tenant_id);

-- What was approved stays as it is, as long as there is the product. A product
-- with a release that must be kept cannot be deleted.
CREATE FUNCTION product_risk_assessments_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF OLD.status = 'approved' AND (TG_OP = 'UPDATE' OR EXISTS (
			SELECT 1 FROM products p JOIN tenants t ON t.tenant_id = p.tenant_id
			WHERE p.product_id = OLD.product_id)) THEN
		RAISE EXCEPTION 'an approved risk assessment cannot be changed' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	IF TG_OP = 'DELETE' THEN
		RETURN OLD;
	END IF;
	RETURN NEW;
END $$;

CREATE TRIGGER product_risk_assessments_guard
	BEFORE DELETE OR UPDATE ON product_risk_assessments
	FOR EACH ROW EXECUTE FUNCTION product_risk_assessments_guard();
