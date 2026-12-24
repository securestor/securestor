package database

import "strings"

// Tamper-evident audit log (audit_logs).
//
// Every row is chained per tenant: a BEFORE INSERT trigger assigns the next
// sequence number and sets
//
//	entry_hash = SHA-256(prev_hash || audit_log_payload(row))
//
// where prev_hash is the previous row's entry_hash (for the first row, a
// genesis hash bound to the tenant) and audit_log_payload is a canonical JSON
// form of the row. Changing, removing or reordering any row breaks every
// later link, which audit_chain_verify reports. All writers are covered
// because the trigger, not the application, computes the chain.
//
// Rows are append-only: UPDATE and DELETE are refused, except when a whole
// tenant is deleted (its rows go with it) and for the one-time chaining of
// rows written before this migration. The application role is not granted
// UPDATE, DELETE or TRUNCATE on the table either.
//
// A database superuser can still disable the triggers and rebuild the whole
// chain. That is what the signed checkpoints are for (internal/auditchain):
// the application periodically signs each tenant's chain head with a key the
// database never sees, so a rebuilt chain no longer matches its checkpoints.
var auditChainMigrations = []string{
	`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS chain_seq BIGINT`,
	`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS prev_hash BYTEA`,
	`ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS entry_hash BYTEA`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_logs_chain ON audit_logs(tenant_id, chain_seq)`,

	// Audit records outlive the users they name: keep the user ID as history
	// instead of rewriting rows (ON DELETE SET NULL) when a user is removed.
	`ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_user_id_fkey`,

	`CREATE TABLE IF NOT EXISTS audit_chain_heads (
		tenant_id UUID PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
		seq BIGINT NOT NULL,
		entry_hash BYTEA NOT NULL,
		updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
	)`,

	`CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
		checkpoint_id BIGSERIAL PRIMARY KEY,
		tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
		seq BIGINT NOT NULL,
		entry_hash BYTEA NOT NULL,
		created_at TIMESTAMPTZ NOT NULL,
		key_id TEXT NOT NULL,
		signature BYTEA NOT NULL,
		UNIQUE (tenant_id, seq)
	)`,

	// The genesis hash binds a chain to its tenant: rows copied from another
	// tenant's chain do not verify.
	`CREATE OR REPLACE FUNCTION audit_chain_genesis(p_tenant UUID) RETURNS BYTEA AS $$
		SELECT sha256(convert_to('securestor:audit-chain:v1:' || p_tenant::text, 'UTF8'))
	$$ LANGUAGE sql IMMUTABLE`,

	// Canonical form of a row. jsonb output is deterministic (keys sorted,
	// whitespace normalised); the timestamp is formatted explicitly so the
	// DateStyle and TimeZone settings do not matter. Version 1: never change
	// this function in place; add a new version.
	`CREATE OR REPLACE FUNCTION audit_log_payload(r audit_logs) RETURNS TEXT AS $$
		SELECT jsonb_build_object(
			'v', 1,
			'log_id', r.log_id,
			'tenant_id', r.tenant_id,
			'seq', r.chain_seq,
			'event_type', r.event_type,
			'resource_type', r.resource_type,
			'resource_id', r.resource_id,
			'user_id', r.user_id,
			'action', r.action,
			'old_value', r.old_value,
			'new_value', r.new_value,
			'ip_address', r.ip_address::text,
			'user_agent', r.user_agent,
			'success', r.success,
			'error_msg', r.error_msg,
			'metadata', r.metadata,
			'timestamp', to_char(r.timestamp, 'YYYY-MM-DD"T"HH24:MI:SS.US')
		)::text
	$$ LANGUAGE sql STABLE`,

	// Appends a row to its tenant's chain. The head row lock serialises
	// writers of one tenant (other tenants are not blocked); under REPEATABLE
	// READ a concurrent append raises a serialisation error instead of forking
	// the chain.
	`CREATE OR REPLACE FUNCTION audit_logs_chain_append() RETURNS trigger AS $$
	DECLARE
		h_seq BIGINT;
		h_hash BYTEA;
	BEGIN
		INSERT INTO audit_chain_heads (tenant_id, seq, entry_hash)
		VALUES (NEW.tenant_id, 0, audit_chain_genesis(NEW.tenant_id))
		ON CONFLICT (tenant_id) DO NOTHING;

		SELECT seq, entry_hash INTO h_seq, h_hash
		FROM audit_chain_heads WHERE tenant_id = NEW.tenant_id FOR UPDATE;

		NEW.chain_seq := h_seq + 1;
		NEW.prev_hash := h_hash;
		NEW.entry_hash := sha256(h_hash || convert_to(audit_log_payload(NEW), 'UTF8'));

		UPDATE audit_chain_heads
		SET seq = NEW.chain_seq, entry_hash = NEW.entry_hash, updated_at = now()
		WHERE tenant_id = NEW.tenant_id;
		RETURN NEW;
	END
	$$ LANGUAGE plpgsql`,

	`DROP TRIGGER IF EXISTS audit_logs_chain_append ON audit_logs`,
	`CREATE TRIGGER audit_logs_chain_append BEFORE INSERT ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION audit_logs_chain_append()`,

	// Append-only guard, shared by the audit tables.
	`CREATE OR REPLACE FUNCTION audit_append_only() RETURNS trigger AS $$
	BEGIN
		IF TG_OP = 'DELETE' THEN
			-- Deleting a tenant removes its audit trail with it (the only delete allowed)
			IF NOT EXISTS (SELECT 1 FROM tenants WHERE tenant_id = OLD.tenant_id) THEN
				RETURN OLD;
			END IF;
		ELSIF TG_TABLE_NAME = 'audit_logs' THEN
			-- (nested: OLD.entry_hash only exists on audit_logs)
			IF current_setting('securestor.audit_backfill', true) = 'on' THEN
				IF OLD.entry_hash IS NULL THEN
					RETURN NEW; -- one-time chaining of rows written before the chain existed
				END IF;
			END IF;
		END IF;
		RAISE EXCEPTION '% is append-only: % refused', TG_TABLE_NAME, TG_OP
			USING ERRCODE = 'insufficient_privilege',
			      HINT = 'Audit records cannot be changed or deleted; see docs/AUDIT_LOG_INTEGRITY.md';
	END
	$$ LANGUAGE plpgsql`,

	`DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs`,
	`CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
		FOR EACH ROW EXECUTE FUNCTION audit_append_only()`,
	`DROP TRIGGER IF EXISTS audit_chain_checkpoints_append_only ON audit_chain_checkpoints`,
	`CREATE TRIGGER audit_chain_checkpoints_append_only BEFORE UPDATE OR DELETE ON audit_chain_checkpoints
		FOR EACH ROW EXECUTE FUNCTION audit_append_only()`,

	// Chain rows that predate the trigger, oldest first. Runs once: afterwards
	// no row has a NULL entry_hash.
	`DO $$
	DECLARE
		r audit_logs;
		h_seq BIGINT;
		h_hash BYTEA;
	BEGIN
		IF NOT EXISTS (SELECT 1 FROM audit_logs WHERE entry_hash IS NULL) THEN
			RETURN;
		END IF;
		PERFORM set_config('securestor.audit_backfill', 'on', true);
		PERFORM set_config('app.bypass_rls', 'on', true);
		FOR r IN SELECT * FROM audit_logs WHERE entry_hash IS NULL
		         ORDER BY tenant_id, timestamp, log_id LOOP
			INSERT INTO audit_chain_heads (tenant_id, seq, entry_hash)
			VALUES (r.tenant_id, 0, audit_chain_genesis(r.tenant_id))
			ON CONFLICT (tenant_id) DO NOTHING;
			SELECT seq, entry_hash INTO h_seq, h_hash
			FROM audit_chain_heads WHERE tenant_id = r.tenant_id FOR UPDATE;
			r.chain_seq := h_seq + 1;
			r.prev_hash := h_hash;
			r.entry_hash := sha256(h_hash || convert_to(audit_log_payload(r), 'UTF8'));
			UPDATE audit_logs SET chain_seq = r.chain_seq, prev_hash = r.prev_hash, entry_hash = r.entry_hash
			WHERE log_id = r.log_id;
			UPDATE audit_chain_heads SET seq = r.chain_seq, entry_hash = r.entry_hash, updated_at = now()
			WHERE tenant_id = r.tenant_id;
		END LOOP;
	END $$`,

	// Recomputes a tenant's chain from p_from (1 = genesis). Returns how many
	// entries were checked, the last good sequence number and hash, and the
	// first problem found (NULL when the chain is intact). Starting later than
	// 1 trusts the entry before p_from; check that one against a checkpoint.
	`CREATE OR REPLACE FUNCTION audit_chain_verify(p_tenant UUID, p_from BIGINT DEFAULT 1)
	RETURNS TABLE (checked BIGINT, last_seq BIGINT, last_hash BYTEA, broken_seq BIGINT, problem TEXT) AS $$
	DECLARE
		r audit_logs;
		expect BIGINT := GREATEST(p_from, 1);
		prev BYTEA;
		n BIGINT := 0;
		h_seq BIGINT;
		h_hash BYTEA;
	BEGIN
		IF expect = 1 THEN
			prev := audit_chain_genesis(p_tenant);
		ELSE
			SELECT a.entry_hash INTO prev FROM audit_logs a WHERE a.tenant_id = p_tenant AND a.chain_seq = expect - 1;
			IF prev IS NULL THEN
				RETURN QUERY SELECT 0::BIGINT, expect - 1, NULL::BYTEA, expect - 1, 'entry missing'::TEXT;
				RETURN;
			END IF;
		END IF;

		IF EXISTS (SELECT 1 FROM audit_logs a WHERE a.tenant_id = p_tenant AND a.entry_hash IS NULL) THEN
			RETURN QUERY SELECT 0::BIGINT, expect - 1, prev, NULL::BIGINT, 'entries without a chain hash'::TEXT;
			RETURN;
		END IF;

		FOR r IN SELECT * FROM audit_logs a WHERE a.tenant_id = p_tenant AND a.chain_seq >= expect ORDER BY a.chain_seq LOOP
			IF r.chain_seq <> expect THEN
				RETURN QUERY SELECT n, expect - 1, prev, expect, 'entry missing (sequence gap)'::TEXT;
				RETURN;
			END IF;
			IF r.prev_hash IS DISTINCT FROM prev THEN
				RETURN QUERY SELECT n, expect - 1, prev, expect, 'chain link broken'::TEXT;
				RETURN;
			END IF;
			IF r.entry_hash IS DISTINCT FROM sha256(prev || convert_to(audit_log_payload(r), 'UTF8')) THEN
				RETURN QUERY SELECT n, expect - 1, prev, expect, 'entry content changed'::TEXT;
				RETURN;
			END IF;
			prev := r.entry_hash;
			expect := expect + 1;
			n := n + 1;
		END LOOP;

		SELECT ch.seq, ch.entry_hash INTO h_seq, h_hash FROM audit_chain_heads ch WHERE ch.tenant_id = p_tenant;
		IF h_seq IS NOT NULL AND (h_seq <> expect - 1 OR h_hash IS DISTINCT FROM prev) THEN
			RETURN QUERY SELECT n, expect - 1, prev, expect, 'latest entries missing (chain head does not match)'::TEXT;
			RETURN;
		END IF;
		RETURN QUERY SELECT n, expect - 1, prev, NULL::BIGINT, NULL::TEXT;
	END
	$$ LANGUAGE plpgsql STABLE`,
}

// auditChainGrants runs after the application role is granted table access:
// the role may only read and append audit records.
var auditChainGrants = []string{
	`DO $$
	BEGIN
		IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
			REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs, audit_chain_checkpoints FROM securestor_app;
		END IF;
	EXCEPTION WHEN insufficient_privilege THEN
		RAISE NOTICE 'skipping audit grants: insufficient privileges';
	END $$`,
}

// withAuditChain inserts the audit chain migrations before row-level security
// is set up (so the new tables are tenant-isolated too) and the grants last.
func withAuditChain(migrations []string) []string {
	at := len(migrations)
	for i, m := range migrations {
		if strings.Contains(m, "CREATE OR REPLACE FUNCTION app_rls_allows") {
			at = i
			break
		}
	}
	out := make([]string, 0, len(migrations)+len(auditChainMigrations)+len(auditChainGrants))
	out = append(out, migrations[:at]...)
	out = append(out, auditChainMigrations...)
	out = append(out, migrations[at:]...)
	return append(out, auditChainGrants...)
}
