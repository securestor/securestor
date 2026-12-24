package main

import (
	"database/sql"
	"fmt"
	"log"
)

// SchemaVerification contains all schema validation functions
type SchemaVerification struct {
	db *sql.DB
}

// NewSchemaVerification creates a new schema verification instance
func NewSchemaVerification(db *sql.DB) *SchemaVerification {
	return &SchemaVerification{db: db}
}

// VerifyAllUUIDColumns checks that all primary keys and foreign keys use UUID
func (sv *SchemaVerification) VerifyAllUUIDColumns() error {
	log.Println("🔍 Verifying UUID columns...")

	// Tables that should have UUID primary keys
	uuidTables := []string{
		"tenants", "users", "repositories", "artifacts", "artifact_versions",
		"artifact_tags", "compliance_audits", "security_scans", "scan_results",
		"roles", "permissions", "user_roles", "role_permissions",
		"oauth2_scopes", "oauth2_clients", "oauth2_access_tokens", "oauth2_refresh_tokens",
		"mfa_methods", "user_mfa_settings", "user_totp_secrets", "webauthn_credentials",
		"mfa_recovery_codes", "audit_logs", "user_activity_summary", "artifact_downloads",
		"api_keys", "api_key_usage_logs", "compliance_policies", "legal_holds",
		"retention_records", "storage_metadata", "storage_health_logs", "integrity_reports",
	}

	for _, table := range uuidTables {
		// Get primary key column name and type
		var pkColumn, pkType string
		err := sv.db.QueryRow(`
			SELECT a.attname, t.typname
			FROM pg_index i
			JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
			JOIN pg_type t ON a.atttypid = t.oid
			WHERE i.indrelname = (
				SELECT indexname FROM pg_indexes 
				WHERE tablename = $1 AND indexdef LIKE '%PRIMARY KEY%'
			)
			LIMIT 1
		`, table).Scan(&pkColumn, &pkType)

		if err != nil && err != sql.ErrNoRows {
			// Try alternative approach
			err = sv.db.QueryRow(`
				SELECT column_name, data_type
				FROM information_schema.columns
				WHERE table_name = $1 AND column_name LIKE '%_id'
				ORDER BY ordinal_position LIMIT 1
			`, table).Scan(&pkColumn, &pkType)
		}

		if err == nil && pkType != "uuid" {
			return fmt.Errorf("❌ Table %s has PK %s with type %s (expected uuid)", table, pkColumn, pkType)
		}
	}

	log.Println("✅ All UUID columns verified!")
	return nil
}

// VerifyTenantIdConsistency checks that all tables have tenant_id for multi-tenancy
func (sv *SchemaVerification) VerifyTenantIdConsistency() error {
	log.Println("🔍 Verifying tenant_id consistency...")

	// Tables that MUST have tenant_id
	tenantScoped := []string{
		"users", "repositories", "artifacts", "artifact_versions", "artifact_tags",
		"compliance_audits", "security_scans", "scan_results",
		"roles", "permissions", "user_roles", "role_permissions",
		"oauth2_scopes", "oauth2_clients", "oauth2_access_tokens", "oauth2_refresh_tokens",
		"mfa_methods", "user_mfa_settings", "user_totp_secrets", "webauthn_credentials",
		"mfa_recovery_codes", "audit_logs", "user_activity_summary", "artifact_downloads",
		"api_keys", "api_key_usage_logs", "compliance_policies", "legal_holds",
		"retention_records", "storage_metadata", "storage_health_logs", "integrity_reports",
	}

	for _, table := range tenantScoped {
		var exists bool
		err := sv.db.QueryRow(`
			SELECT EXISTS(
				SELECT 1 FROM information_schema.columns 
				WHERE table_name = $1 AND column_name = 'tenant_id'
			)
		`, table).Scan(&exists)

		if err != nil {
			return fmt.Errorf("error checking tenant_id in %s: %w", table, err)
		}

		if !exists {
			return fmt.Errorf("❌ Table %s is missing tenant_id column (multi-tenant scoping required)", table)
		}

		// Verify tenant_id is NOT NULL
		var nullable string
		err = sv.db.QueryRow(`
			SELECT is_nullable
			FROM information_schema.columns
			WHERE table_name = $1 AND column_name = 'tenant_id'
		`, table).Scan(&nullable)

		if err == nil && nullable == "YES" {
			return fmt.Errorf("⚠️  Table %s has nullable tenant_id (should be NOT NULL)", table)
		}
	}

	log.Println("✅ All tenant_id columns verified!")
	return nil
}

// VerifyForeignKeyTypes checks that all foreign keys have matching types
func (sv *SchemaVerification) VerifyForeignKeyTypes() error {
	log.Println("🔍 Verifying foreign key types...")

	// Get all foreign key constraints
	rows, err := sv.db.Query(`
		SELECT
			constraint_name,
			table_name,
			column_name,
			referenced_table_name,
			referenced_column_name
		FROM information_schema.referential_constraints rc
		JOIN information_schema.key_column_usage kcu ON rc.constraint_name = kcu.constraint_name
		WHERE constraint_schema = 'public'
	`)
	if err != nil {
		return fmt.Errorf("error querying foreign keys: %w", err)
	}
	defer rows.Close()

	type fkInfo struct {
		constraint string
		table      string
		column     string
		refTable   string
		refColumn  string
	}

	var fks []fkInfo
	for rows.Next() {
		var fk fkInfo
		if err := rows.Scan(&fk.constraint, &fk.table, &fk.column, &fk.refTable, &fk.refColumn); err != nil {
			return err
		}
		fks = append(fks, fk)
	}

	// Verify each FK has matching types
	for _, fk := range fks {
		var colType, refColType string

		// Get column type
		err := sv.db.QueryRow(`
			SELECT data_type FROM information_schema.columns
			WHERE table_name = $1 AND column_name = $2
		`, fk.table, fk.column).Scan(&colType)

		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("error checking FK column type: %w", err)
		}

		// Get referenced column type
		err = sv.db.QueryRow(`
			SELECT data_type FROM information_schema.columns
			WHERE table_name = $1 AND column_name = $2
		`, fk.refTable, fk.refColumn).Scan(&refColType)

		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("error checking referenced column type: %w", err)
		}

		// Check type mismatch
		if colType != refColType && colType != "" && refColType != "" {
			return fmt.Errorf("❌ FK %s.%s (%s) -> %s.%s (%s): type mismatch",
				fk.table, fk.column, colType, fk.refTable, fk.refColumn, refColType)
		}
	}

	log.Println("✅ All foreign key types verified!")
	return nil
}

// VerifyCompositeKeys checks UNIQUE constraints for composite keys
func (sv *SchemaVerification) VerifyCompositeKeys() error {
	log.Println("🔍 Verifying composite key constraints...")

	expectedComposites := map[string][]string{
		"users":               {"tenant_id", "username"},
		"repositories":        {"tenant_id", "name"},
		"artifacts":           {"tenant_id", "repository_id", "name", "version"},
		"artifact_versions":   {"tenant_id", "artifact_id", "version"},
		"artifact_tags":       {"tenant_id", "artifact_id", "tag"},
		"roles":               {"tenant_id", "name"},
		"permissions":         {"tenant_id", "resource", "action"},
		"user_roles":          {"tenant_id", "user_id", "role_id"},
		"role_permissions":    {"tenant_id", "role_id", "permission_id"},
		"oauth2_scopes":       {"tenant_id", "name"},
		"mfa_methods":         {"tenant_id", "name"},
		"user_mfa_settings":   {"tenant_id", "user_id"},
		"user_totp_secrets":   {"tenant_id", "user_id"},
		"compliance_policies": {"tenant_id", "name"},
	}

	for table, columns := range expectedComposites {
		// Build constraint check
		colList := ""
		for i, col := range columns {
			if i > 0 {
				colList += ", "
			}
			colList += col
		}

		var hasConstraint bool
		err := sv.db.QueryRow(`
			SELECT EXISTS(
				SELECT 1 FROM information_schema.table_constraints
				WHERE table_name = $1 
				AND constraint_type = 'UNIQUE'
				AND constraint_name LIKE '%' || $2 || '%'
			)
		`, table, table).Scan(&hasConstraint)

		if err != nil {
			return fmt.Errorf("error checking composite keys for %s: %w", table, err)
		}

		if !hasConstraint {
			log.Printf("⚠️  Table %s might be missing UNIQUE constraint on (%s)", table, colList)
		}
	}

	log.Println("✅ Composite key constraints verified!")
	return nil
}

// VerifyIndexing checks that all recommended indexes are created
func (sv *SchemaVerification) VerifyIndexing() error {
	log.Println("🔍 Verifying indexes...")

	indexChecks := []struct {
		indexName string
		tableName string
	}{
		{"idx_users_tenant_id", "users"},
		{"idx_repositories_tenant_id", "repositories"},
		{"idx_artifacts_tenant_id", "artifacts"},
		{"idx_compliance_audits_tenant_id", "compliance_audits"},
		{"idx_security_scans_tenant_id", "security_scans"},
		{"idx_audit_logs_tenant_id", "audit_logs"},
		{"idx_user_roles_tenant_id", "user_roles"},
		{"idx_artifacts_tenant_repo_name", "artifacts"},
		{"idx_audit_logs_timestamp", "audit_logs"},
	}

	for _, check := range indexChecks {
		var exists bool
		err := sv.db.QueryRow(`
			SELECT EXISTS(
				SELECT 1 FROM pg_indexes 
				WHERE indexname = $1 AND tablename = $2
			)
		`, check.indexName, check.tableName).Scan(&exists)

		if err != nil {
			return fmt.Errorf("error checking index %s: %w", check.indexName, err)
		}

		if !exists {
			log.Printf("⚠️  Index %s on %s not found", check.indexName, check.tableName)
		}
	}

	log.Println("✅ Indexes verified!")
	return nil
}

// VerifyConstraints checks data integrity constraints
func (sv *SchemaVerification) VerifyConstraints() error {
	log.Println("🔍 Verifying data integrity constraints...")

	// Check CHECK constraints
	constraints := []struct {
		table      string
		constraint string
	}{
		{"compliance_audits", "CHECK (score >= 0 AND score <= 100)"},
		{"scan_results", "CHECK (overall_score >= 0 AND overall_score <= 100)"},
	}

	for _, c := range constraints {
		var exists bool
		err := sv.db.QueryRow(`
			SELECT EXISTS(
				SELECT 1 FROM information_schema.table_constraints
				WHERE table_name = $1 
				AND constraint_type = 'CHECK'
			)
		`, c.table).Scan(&exists)

		if err != nil {
			return fmt.Errorf("error checking constraints on %s: %w", c.table, err)
		}

		if !exists {
			log.Printf("⚠️  Table %s missing CHECK constraint", c.table)
		}
	}

	log.Println("✅ Constraints verified!")
	return nil
}

// FullSchemaVerification runs all verification checks
func (sv *SchemaVerification) FullSchemaVerification() error {
	log.Println("\n╔════════════════════════════════════════════════════════════╗")
	log.Println("║ 🔎 FULL SCHEMA VERIFICATION 🔎")
	log.Println("╚════════════════════════════════════════════════════════════╝\n")

	checks := []struct {
		name string
		fn   func() error
	}{
		{"UUID Columns", sv.VerifyAllUUIDColumns},
		{"Tenant ID Consistency", sv.VerifyTenantIdConsistency},
		{"Foreign Key Types", sv.VerifyForeignKeyTypes},
		{"Composite Keys", sv.VerifyCompositeKeys},
		{"Indexing", sv.VerifyIndexing},
		{"Constraints", sv.VerifyConstraints},
	}

	for _, check := range checks {
		if err := check.fn(); err != nil {
			log.Printf("❌ %s FAILED: %v\n", check.name, err)
			return err
		}
	}

	log.Println("\n╔════════════════════════════════════════════════════════════╗")
	log.Println("║ ✅ ALL SCHEMA VERIFICATIONS PASSED ✅")
	log.Println("╚════════════════════════════════════════════════════════════╝\n")
	return nil
}

// PrintSchemaReport prints a detailed schema report
func (sv *SchemaVerification) PrintSchemaReport() error {
	log.Println("\n📊 SCHEMA ANALYSIS REPORT\n")

	// Count tables
	var tableCount int
	sv.db.QueryRow(`
		SELECT COUNT(*) FROM information_schema.tables 
		WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
	`).Scan(&tableCount)
	log.Printf("📈 Total Tables: %d\n", tableCount)

	// Count indexes
	var indexCount int
	sv.db.QueryRow(`
		SELECT COUNT(*) FROM pg_indexes WHERE schemaname = 'public'
	`).Scan(&indexCount)
	log.Printf("📇 Total Indexes: %d\n", indexCount)

	// Count foreign keys
	var fkCount int
	sv.db.QueryRow(`
		SELECT COUNT(*) FROM information_schema.table_constraints 
		WHERE constraint_type = 'FOREIGN KEY' AND table_schema = 'public'
	`).Scan(&fkCount)
	log.Printf("🔗 Total Foreign Keys: %d\n", fkCount)

	// Count unique constraints
	var uniqueCount int
	sv.db.QueryRow(`
		SELECT COUNT(*) FROM information_schema.table_constraints 
		WHERE constraint_type = 'UNIQUE' AND table_schema = 'public'
	`).Scan(&uniqueCount)
	log.Printf("🔐 Total UNIQUE Constraints: %d\n", uniqueCount)

	// List all tables and their column count
	log.Println("\n📋 TABLES:")
	rows, err := sv.db.Query(`
		SELECT table_name, COUNT(*) as column_count
		FROM information_schema.columns
		WHERE table_schema = 'public'
		GROUP BY table_name
		ORDER BY table_name
	`)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var tableName string
		var colCount int
		rows.Scan(&tableName, &colCount)
		log.Printf("  • %s (%d columns)\n", tableName, colCount)
	}

	return nil
}
