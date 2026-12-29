-- Security advisories about a vulnerability of a product (Cyber Resilience Act, Annex I, Part II (4)).
-- One for each product and vulnerability; its versions are below.
CREATE TABLE product_advisories (
	advisory_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	vulnerability_id VARCHAR(100) NOT NULL,
	tracking_id TEXT NOT NULL, -- names the advisory for its readers, so it stays when the product is renamed
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (product_id, vulnerability_id),
	UNIQUE (tenant_id, tracking_id)
);

CREATE TABLE product_advisory_versions (
	advisory_id UUID NOT NULL REFERENCES product_advisories(advisory_id) ON DELETE CASCADE,
	version INTEGER NOT NULL CHECK (version > 0),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	status VARCHAR(20) NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'review', 'published')),
	tracking_status VARCHAR(20) NOT NULL DEFAULT '' CHECK (tracking_status IN ('', 'interim', 'final')), -- empty: decided at the review
	title TEXT NOT NULL DEFAULT '',   -- empty: written by SecureStor
	summary TEXT NOT NULL DEFAULT '', -- the same
	advice TEXT NOT NULL DEFAULT '',  -- what users should do
	changes TEXT NOT NULL DEFAULT '', -- since the version before
	-- Publication can wait when it would harm more than it helps, with a reason.
	delay_reason TEXT,
	delay_review_on DATE,
	delayed_by VARCHAR(255),
	delayed_at TIMESTAMPTZ,
	document TEXT, -- as reviewed or published, byte for byte
	sha256 CHAR(64),
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	submitted_by VARCHAR(255),
	submitted_at TIMESTAMPTZ,
	published_by VARCHAR(255),
	published_at TIMESTAMPTZ,
	PRIMARY KEY (advisory_id, version),
	CHECK (status = 'draft' OR (document IS NOT NULL AND sha256 IS NOT NULL AND tracking_status <> '')),
	CHECK ((status = 'published') = (published_at IS NOT NULL)),
	CHECK ((delay_reason IS NULL) = (delay_review_on IS NULL))
);
-- One version at a time is being worked on.
CREATE UNIQUE INDEX idx_product_advisory_versions_open ON product_advisory_versions(advisory_id) WHERE status <> 'published';
CREATE INDEX idx_product_advisory_versions_tenant ON product_advisory_versions(tenant_id);
CREATE INDEX idx_product_advisory_versions_product ON product_advisory_versions(product_id);

-- What was published stays as it is, as long as there is the product. A product
-- with a release that must be kept cannot be deleted.
CREATE FUNCTION product_advisory_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF OLD.status = 'published' AND (TG_OP = 'UPDATE' OR EXISTS (
			SELECT 1 FROM products p JOIN tenants t ON t.tenant_id = p.tenant_id
			WHERE p.product_id = OLD.product_id)) THEN
		RAISE EXCEPTION 'a published advisory cannot be changed' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	IF TG_OP = 'DELETE' THEN
		RETURN OLD;
	END IF;
	RETURN NEW;
END $$;

CREATE TRIGGER product_advisory_versions_guard
	BEFORE DELETE OR UPDATE ON product_advisory_versions
	FOR EACH ROW EXECUTE FUNCTION product_advisory_versions_guard();
