-- Legal holds: effective when placed, released only by two people, enforced
-- by the database whatever code path deletes or overwrites content.

-- 1. Holds protect from the moment they are placed. Holds still waiting for
--    approvals under the old workflow take effect now: preserving too much is
--    recoverable, destroying evidence is not.
UPDATE legal_holds SET status = 'active', updated_at = NOW() WHERE status = 'pending';

-- 2. Two-person release: one person asks, another confirms.
ALTER TABLE legal_holds ADD COLUMN IF NOT EXISTS release_requested_by UUID REFERENCES users(user_id);
ALTER TABLE legal_holds ADD COLUMN IF NOT EXISTS release_requested_at TIMESTAMP;
ALTER TABLE legal_holds ADD COLUMN IF NOT EXISTS release_request_reason TEXT;

ALTER TABLE legal_hold_audit DROP CONSTRAINT IF EXISTS legal_hold_audit_action_check;
ALTER TABLE legal_hold_audit ADD CONSTRAINT legal_hold_audit_action_check CHECK (action IN (
    'created', 'legal_approved', 'legal_rejected', 'compliance_approved', 'compliance_rejected',
    'executive_approved', 'executive_rejected', 'activated', 'modified', 'released',
    'expired', 'delete_blocked', 'purge_blocked', 'overwrite_blocked',
    'release_requested', 'release_cancelled'
));

-- 3. Does an active hold cover this artifact (or, with p_artifact NULL, any
--    content of the repository)? end_date is a review date: holds end only
--    when released.
CREATE OR REPLACE FUNCTION legal_hold_covers(p_tenant uuid, p_repository uuid, p_artifact uuid)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM legal_holds lh
        WHERE lh.tenant_id = p_tenant AND lh.status IN ('active', 'pending')
          AND (
            lh.scope_type = 'tenant'
            OR (lh.scope_type = 'repository' AND lh.repository_id = p_repository)
            OR (lh.scope_type = 'artifact' AND p_artifact = ANY(lh.artifact_ids))
            OR EXISTS (SELECT 1 FROM legal_hold_artifacts lha
                       WHERE lha.hold_id = lh.hold_id AND lha.artifact_id = p_artifact)
          )
    )
$$;

-- 4. Content under a hold cannot be deleted, by any statement: an artifact
--    delete, a repository or tenant delete (cascade), a retention job.
CREATE OR REPLACE FUNCTION artifacts_legal_hold_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF legal_hold_covers(OLD.tenant_id, OLD.repository_id, OLD.artifact_id) THEN
            RAISE EXCEPTION 'artifact % is under an active legal hold', OLD.artifact_id
                USING ERRCODE = 'LH001';
        END IF;
        RETURN OLD;
    END IF;
    -- UPDATE: replacing the content (a re-upload of the same version)
    IF (NEW.checksum IS DISTINCT FROM OLD.checksum OR NEW.size IS DISTINCT FROM OLD.size)
       AND legal_hold_covers(OLD.tenant_id, OLD.repository_id, OLD.artifact_id) THEN
        RAISE EXCEPTION 'artifact % is under an active legal hold', OLD.artifact_id
            USING ERRCODE = 'LH001';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS artifacts_legal_hold_guard ON artifacts;
CREATE TRIGGER artifacts_legal_hold_guard
    BEFORE DELETE OR UPDATE OF checksum, size ON artifacts
    FOR EACH ROW EXECUTE FUNCTION artifacts_legal_hold_guard();

-- 5. A hold in force cannot be deleted (which would also happen when its
--    tenant is deleted), and it ends only through a release that names who
--    released it and why. A released hold stays released.
CREATE OR REPLACE FUNCTION legal_holds_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status IN ('active', 'pending') THEN
            RAISE EXCEPTION 'legal hold % is % and cannot be deleted', OLD.case_number, OLD.status
                USING ERRCODE = 'LH001';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.status = 'active' AND NEW.status <> 'active'
       AND (NEW.status <> 'released' OR NEW.released_by IS NULL OR coalesce(NEW.release_reason, '') = '') THEN
        RAISE EXCEPTION 'legal hold % can only end through a release', OLD.case_number
            USING ERRCODE = 'LH001';
    END IF;
    IF OLD.status = 'released' AND NEW.status <> 'released' THEN
        RAISE EXCEPTION 'legal hold % was released and cannot be reopened', OLD.case_number
            USING ERRCODE = 'LH001';
    END IF;
    IF OLD.status = 'active' AND (
        NEW.scope_type IS DISTINCT FROM OLD.scope_type
        OR NEW.repository_id IS DISTINCT FROM OLD.repository_id
        OR NOT (OLD.artifact_ids IS NULL OR OLD.artifact_ids <@ coalesce(NEW.artifact_ids, '{}'))
        OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id) THEN
        RAISE EXCEPTION 'the scope of active legal hold % can only grow', OLD.case_number
            USING ERRCODE = 'LH001';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS legal_holds_guard ON legal_holds;
CREATE TRIGGER legal_holds_guard
    BEFORE DELETE OR UPDATE ON legal_holds
    FOR EACH ROW EXECUTE FUNCTION legal_holds_guard();

CREATE INDEX IF NOT EXISTS idx_legal_holds_open ON legal_holds (tenant_id, scope_type) WHERE status IN ('active', 'pending');

-- 6. The SQL checks used by erasure requests follow the same rule: a hold is in
--    force until it is released, whatever its review date.
CREATE OR REPLACE FUNCTION check_legal_hold(
	p_tenant_id UUID,
	p_artifact_id UUID,
	p_repository_id UUID DEFAULT NULL
) RETURNS TABLE (
	is_blocked BOOLEAN,
	hold_case_number VARCHAR,
	hold_reason TEXT
) AS $$
BEGIN
	RETURN QUERY
	SELECT 
TRUE as is_blocked,
lh.case_number,
lh.reason
	FROM legal_holds lh
	WHERE lh.tenant_id = p_tenant_id
	  AND lh.status IN ('active', 'pending')
	  AND (
  (lh.scope_type = 'tenant') OR
  (lh.scope_type = 'repository' AND lh.repository_id = p_repository_id) OR
  (lh.scope_type = 'artifact' AND p_artifact_id = ANY(lh.artifact_ids))
	  )
	LIMIT 1;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION check_erasure_legal_holds(
	p_tenant_id UUID,
	p_artifact_ids UUID[],
	p_repository_id UUID DEFAULT NULL
) RETURNS TABLE (
	is_blocked BOOLEAN,
	blocking_holds INTEGER,
	hold_details JSONB
) AS $$
DECLARE
	v_blocking_count INTEGER;
	v_hold_info JSONB;
BEGIN
	SELECT 
COUNT(*),
jsonb_agg(jsonb_build_object(
	'hold_id', lh.hold_id,
	'case_number', lh.case_number,
	'reason', lh.reason
))
	INTO v_blocking_count, v_hold_info
	FROM legal_holds lh
	WHERE lh.tenant_id = p_tenant_id
	  AND lh.status IN ('active', 'pending')
	  AND (
  (lh.scope_type = 'tenant') OR
  (lh.scope_type = 'repository' AND lh.repository_id = p_repository_id) OR
  (lh.scope_type = 'artifact' AND lh.artifact_ids && p_artifact_ids)
	  );
	
	RETURN QUERY SELECT 
(v_blocking_count > 0),
v_blocking_count,
COALESCE(v_hold_info, '[]'::jsonb);
END;
$$ LANGUAGE plpgsql;
