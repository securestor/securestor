CREATE OR REPLACE FUNCTION product_releases_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    keep_until date := release_keep_until(OLD.status, OLD.released_at, OLD.support_until, OLD.created_at);
BEGIN
    IF OLD.protection_lifted_at IS NULL AND keep_until >= current_date
       AND (TG_OP = 'DELETE' OR coalesce(release_keep_until(NEW.status, NEW.released_at, NEW.support_until, NEW.created_at) < current_date, true))
       AND EXISTS (SELECT 1 FROM product_release_artifacts WHERE release_id = OLD.release_id)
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

DROP TABLE release_technical_files;
DROP TABLE product_documents;
DROP FUNCTION release_technical_files_guard();
DROP FUNCTION product_files_queue_removal();
