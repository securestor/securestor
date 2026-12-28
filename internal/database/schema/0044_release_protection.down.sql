DROP TRIGGER product_release_artifacts_guard ON product_release_artifacts;
DROP TRIGGER product_releases_guard ON product_releases;
DROP TRIGGER artifacts_release_guard ON artifacts;
DROP FUNCTION product_release_artifacts_guard();
DROP FUNCTION product_releases_guard();
DROP FUNCTION artifacts_release_guard();
DROP FUNCTION release_keep_until(text, date, date, timestamptz);
ALTER TABLE product_releases
    DROP COLUMN protection_lifted_at, DROP COLUMN protection_lifted_by, DROP COLUMN protection_lift_reason;
