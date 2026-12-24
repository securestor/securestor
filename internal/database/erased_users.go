package database

// VisibleAuditMetadata is an SQL expression for an audit_logs row's metadata
// (table alias al) as people may see it. The audit log is append-only and
// hash-chained, so a name written into an entry cannot be removed when its
// owner's personal data is erased. It is left out wherever entries are read:
// from the entries of an erased account, and from sign-in attempts that were
// recorded with only the name that was typed.
const VisibleAuditMetadata = `CASE
	WHEN al.metadata ?| ARRAY['username', 'actor'] AND (
		EXISTS (SELECT 1 FROM users eu WHERE eu.user_id = al.user_id AND right(eu.email, 15) = '@erased.invalid')
		OR (al.user_id IS NULL AND EXISTS (
			SELECT 1 FROM data_erasure_requests er
			WHERE er.tenant_id = al.tenant_id AND er.status = 'completed'
			  AND er.metadata->'subject_login_sha256' ? encode(sha256(convert_to(lower(trim(al.metadata->>'username')), 'UTF8')), 'hex'))))
	THEN al.metadata - 'username' - 'actor'
	ELSE al.metadata END`
