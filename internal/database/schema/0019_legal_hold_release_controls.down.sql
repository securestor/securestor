-- The SQL checks as the baseline defined them.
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
	  AND lh.status = 'active'
	  AND (lh.end_date IS NULL OR lh.end_date > CURRENT_TIMESTAMP)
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
	  AND lh.status = 'active'
	  AND (lh.end_date IS NULL OR lh.end_date > CURRENT_TIMESTAMP)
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

-- Holds activated by the up script stay active: which were pending is not
-- recorded, and lifting protection is never automatic.
DROP INDEX IF EXISTS idx_legal_holds_open;
DROP TRIGGER IF EXISTS legal_holds_guard ON legal_holds;
DROP FUNCTION IF EXISTS legal_holds_guard();
DROP TRIGGER IF EXISTS artifacts_legal_hold_guard ON artifacts;
DROP FUNCTION IF EXISTS artifacts_legal_hold_guard();
DROP FUNCTION IF EXISTS legal_hold_covers(uuid, uuid, uuid);

DELETE FROM legal_hold_audit WHERE action IN ('release_requested', 'release_cancelled');
ALTER TABLE legal_hold_audit DROP CONSTRAINT IF EXISTS legal_hold_audit_action_check;
ALTER TABLE legal_hold_audit ADD CONSTRAINT legal_hold_audit_action_check CHECK (action IN (
    'created', 'legal_approved', 'legal_rejected', 'compliance_approved', 'compliance_rejected',
    'executive_approved', 'executive_rejected', 'activated', 'modified', 'released',
    'expired', 'delete_blocked', 'purge_blocked', 'overwrite_blocked'
));

ALTER TABLE legal_holds DROP COLUMN IF EXISTS release_request_reason;
ALTER TABLE legal_holds DROP COLUMN IF EXISTS release_requested_at;
ALTER TABLE legal_holds DROP COLUMN IF EXISTS release_requested_by;
