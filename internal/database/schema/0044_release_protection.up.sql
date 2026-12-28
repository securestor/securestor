-- What was released stays available: for ten years after the release, or until
-- the support period ends if that is later (Cyber Resilience Act, Art. 13(9)).
-- An administrator can lift this for a release, with a reason.
ALTER TABLE product_releases
    ADD COLUMN protection_lifted_at TIMESTAMPTZ,
    ADD COLUMN protection_lifted_by VARCHAR(255),
    ADD COLUMN protection_lift_reason TEXT,
    ADD CHECK (protection_lifted_at IS NULL OR protection_lift_reason <> '');

-- The last day a release has to stay available. A planned one is not out yet.
CREATE FUNCTION release_keep_until(r_status text, r_released date, r_support date, r_created timestamptz)
RETURNS date LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN r_status <> 'planned' THEN
        greatest((coalesce(r_released, (r_created AT TIME ZONE 'UTC')::date) + interval '10 years')::date, r_support) END
$$;

-- 1. A released artifact is not deleted and its content is not replaced, by any
--    statement: a delete in the app or by a package manager, a retention rule,
--    the deletion of its repository. SQLSTATE RP001; DETAIL is the release and
--    HINT the last day. An approved erasure request goes through (the law can
--    require it), and so does the deletion of the whole tenant.
CREATE FUNCTION artifacts_release_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    ids uuid[] := ARRAY[OLD.artifact_id];
    release_name text;
    keep_until date;
BEGIN
    IF TG_OP = 'UPDATE' AND NEW.checksum IS NOT DISTINCT FROM OLD.checksum AND NEW.size IS NOT DISTINCT FROM OLD.size THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' AND current_setting('securestor.release_protection', true) = 'erasure' THEN
        RETURN OLD;
    END IF;
    -- The image of one platform belongs to the images that refer to it.
    IF OLD.metadata ? 'manifest_digest' THEN
        ids := ids || ARRAY(SELECT i.artifact_id FROM artifacts i
            WHERE i.tenant_id = OLD.tenant_id AND i.repository_id = OLD.repository_id AND i.name = OLD.name
              AND i.metadata @> jsonb_build_object('child_digests', jsonb_build_array(OLD.checksum)));
    END IF;
    SELECT p.name || ' ' || r.version, release_keep_until(r.status, r.released_at, r.support_until, r.created_at)
        INTO release_name, keep_until
        FROM product_release_artifacts l
        JOIN product_releases r ON r.release_id = l.release_id
        JOIN products p ON p.product_id = r.product_id
        WHERE l.tenant_id = OLD.tenant_id AND l.artifact_id = ANY (ids) AND r.protection_lifted_at IS NULL
          AND release_keep_until(r.status, r.released_at, r.support_until, r.created_at) >= current_date
        ORDER BY 2 DESC LIMIT 1;
    IF FOUND AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id) THEN
        RAISE EXCEPTION 'artifact % belongs to a product release', OLD.artifact_id
            USING ERRCODE = 'RP001', DETAIL = release_name, HINT = keep_until::text;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER artifacts_release_guard
    BEFORE DELETE OR UPDATE OF checksum, size ON artifacts
    FOR EACH ROW EXECUTE FUNCTION artifacts_release_guard();

-- 2. Nor does a release with artifacts go away, alone or with its product, or
--    lose its protection by an edit.
CREATE FUNCTION product_releases_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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

CREATE TRIGGER product_releases_guard
    BEFORE DELETE OR UPDATE OF status, released_at, support_until ON product_releases
    FOR EACH ROW EXECUTE FUNCTION product_releases_guard();

-- 3. Nor is an artifact taken out of such a release. When the artifact or the
--    release itself was deleted, the guards above have allowed it.
CREATE FUNCTION product_release_artifacts_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    release_name text;
    keep_until date;
BEGIN
    SELECT p.name || ' ' || r.version, release_keep_until(r.status, r.released_at, r.support_until, r.created_at)
        INTO release_name, keep_until
        FROM product_releases r JOIN products p ON p.product_id = r.product_id
        WHERE r.release_id = OLD.release_id AND r.protection_lifted_at IS NULL
          AND release_keep_until(r.status, r.released_at, r.support_until, r.created_at) >= current_date
          AND EXISTS (SELECT 1 FROM artifacts WHERE artifact_id = OLD.artifact_id)
          AND EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id);
    IF FOUND THEN
        RAISE EXCEPTION 'artifact % belongs to a product release', OLD.artifact_id
            USING ERRCODE = 'RP001', DETAIL = release_name, HINT = keep_until::text;
    END IF;
    RETURN OLD;
END $$;

CREATE TRIGGER product_release_artifacts_guard
    BEFORE DELETE ON product_release_artifacts
    FOR EACH ROW EXECUTE FUNCTION product_release_artifacts_guard();
