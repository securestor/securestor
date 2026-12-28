-- Documents a manufacturer adds to the technical documentation of a product, or
-- of one release of it (Cyber Resilience Act, Annex VII): the risk assessment,
-- the architecture, test reports.
CREATE TABLE product_documents (
	document_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	release_id UUID REFERENCES product_releases(release_id) ON DELETE CASCADE, -- null: every release
	kind VARCHAR(40) NOT NULL,
	title VARCHAR(255) NOT NULL,
	filename VARCHAR(255) NOT NULL,
	size BIGINT NOT NULL,
	sha256 CHAR(64) NOT NULL,
	storage_id TEXT NOT NULL,
	content JSONB NOT NULL, -- how to read it: encryption key and algorithm
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_product_documents_product ON product_documents(product_id);
CREATE INDEX idx_product_documents_release ON product_documents(release_id);

-- The technical file of a release as it was at one moment. Authorities can ask
-- for it for ten years (Art. 13(13)), so a version is never changed.
CREATE TABLE release_technical_files (
	file_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
	release_id UUID NOT NULL REFERENCES product_releases(release_id) ON DELETE CASCADE,
	version INTEGER NOT NULL CHECK (version > 0),
	note TEXT,
	size BIGINT NOT NULL,
	sha256 CHAR(64) NOT NULL,
	signing_key_id VARCHAR(100) NOT NULL,
	confidential BOOLEAN NOT NULL DEFAULT false, -- contains reports only administrators may see
	checklist JSONB NOT NULL,
	sources JSONB NOT NULL, -- the documents and artifacts it was made from
	storage_id TEXT NOT NULL,
	content JSONB NOT NULL,
	created_by VARCHAR(255),
	created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
	UNIQUE (release_id, version)
);
CREATE INDEX idx_release_technical_files_product ON release_technical_files(product_id);

-- A frozen file stays as it is, and stays as long as its release has to. When
-- the release itself was deleted, its own guard has allowed it.
CREATE FUNCTION release_technical_files_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
	release_name text;
	keep_until date;
BEGIN
	IF TG_OP = 'UPDATE' THEN
		RAISE EXCEPTION 'a frozen technical file cannot be changed' USING ERRCODE = 'integrity_constraint_violation';
	END IF;
	SELECT coalesce(p.name || ' ', '') || r.version, release_keep_until(r.status, r.released_at, r.support_until, r.created_at)
		INTO release_name, keep_until
		FROM product_releases r LEFT JOIN products p ON p.product_id = r.product_id
		WHERE r.release_id = OLD.release_id AND r.protection_lifted_at IS NULL
		  AND release_keep_until(r.status, r.released_at, r.support_until, r.created_at) >= current_date
		  AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id);
	IF FOUND THEN
		RAISE EXCEPTION 'the technical file belongs to a product release'
			USING ERRCODE = 'RP001', DETAIL = release_name, HINT = keep_until::text;
	END IF;
	RETURN OLD;
END $$;

CREATE TRIGGER release_technical_files_guard
	BEFORE DELETE OR UPDATE ON release_technical_files
	FOR EACH ROW EXECUTE FUNCTION release_technical_files_guard();

-- The stored file goes with its row, however that is deleted. Files are stored
-- under the product's ID. A deleted tenant's files are removed as a whole.
CREATE FUNCTION product_files_queue_removal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	INSERT INTO content_deletions (tenant_id, repository_id, storage_id)
		SELECT OLD.tenant_id, OLD.product_id, OLD.storage_id
		WHERE EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id)
		ON CONFLICT (tenant_id, repository_id, storage_id) DO NOTHING;
	RETURN NULL;
END $$;

CREATE TRIGGER product_documents_queue_removal
	AFTER DELETE ON product_documents
	FOR EACH ROW EXECUTE FUNCTION product_files_queue_removal();
CREATE TRIGGER release_technical_files_queue_removal
	AFTER DELETE ON release_technical_files
	FOR EACH ROW EXECUTE FUNCTION product_files_queue_removal();

-- A release with a frozen file is protected like one with artifacts.
CREATE OR REPLACE FUNCTION product_releases_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    keep_until date := release_keep_until(OLD.status, OLD.released_at, OLD.support_until, OLD.created_at);
BEGIN
    IF OLD.protection_lifted_at IS NULL AND keep_until >= current_date
       AND (TG_OP = 'DELETE' OR coalesce(release_keep_until(NEW.status, NEW.released_at, NEW.support_until, NEW.created_at) < current_date, true))
       AND (EXISTS (SELECT 1 FROM product_release_artifacts WHERE release_id = OLD.release_id)
            OR EXISTS (SELECT 1 FROM release_technical_files WHERE release_id = OLD.release_id))
       AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id) THEN
        RAISE EXCEPTION 'product release % is protected', OLD.release_id
            USING ERRCODE = 'RP001', HINT = keep_until::text,
                  DETAIL = coalesce((SELECT name || ' ' FROM products WHERE product_id = OLD.product_id), '') || OLD.version;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;
