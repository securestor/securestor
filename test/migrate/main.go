package main

import (
	"database/sql"
	"fmt"
	"log"

	_ "github.com/lib/pq"
)

func main() {
	// Database connection
	dbURL := "postgres://securestor:securestor123@localhost:5432/securestor?sslmode=disable"
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		log.Fatal("Failed to connect to database:", err)
	}
	defer db.Close()

	// Test connection
	if err := db.Ping(); err != nil {
		log.Fatal("Failed to ping database:", err)
	}

	fmt.Println("🚀 Starting fresh enterprise schema migration...")

	// Run migrations directly
	if err := runMigrations(db); err != nil {
		log.Fatal("Migration failed:", err)
	}

	fmt.Println("✅ Enterprise schema migration completed successfully!")

	// Verify tables were created
	rows, err := db.Query(`
		SELECT table_name, 
		       (SELECT count(*) FROM information_schema.columns WHERE table_name = t.table_name) as column_count
		FROM information_schema.tables t 
		WHERE table_schema = 'public' 
		AND table_type = 'BASE TABLE'
		ORDER BY table_name
	`)
	if err != nil {
		log.Fatal("Failed to query tables:", err)
	}
	defer rows.Close()

	fmt.Println("\n📋 Created Tables:")
	fmt.Println("Table Name                | Columns")
	fmt.Println("--------------------------|--------")

	tableCount := 0
	for rows.Next() {
		var tableName string
		var columnCount int
		if err := rows.Scan(&tableName, &columnCount); err != nil {
			log.Fatal("Failed to scan row:", err)
		}
		fmt.Printf("%-25s | %d\n", tableName, columnCount)
		tableCount++
	}

	fmt.Printf("\n🎯 Total tables created: %d\n", tableCount)

	// Insert test tenant and user
	fmt.Println("\n🔧 Creating test tenant and user...")

	var tenantID string
	err = db.QueryRow(`
		INSERT INTO tenants (tenant_name, contact_email, billing_plan, max_storage_gb, max_users) 
		VALUES ('Test Company', 'admin@testcompany.com', 'enterprise', 100, 5) 
		RETURNING tenant_id
	`).Scan(&tenantID)
	if err != nil {
		log.Fatal("Failed to create test tenant:", err)
	}

	var userID string
	err = db.QueryRow(`
		INSERT INTO users (tenant_id, username, email, first_name, last_name, is_active, is_email_verified) 
		VALUES ($1, 'testuser', 'test@testcompany.com', 'Test', 'User', true, true) 
		RETURNING user_id
	`, tenantID).Scan(&userID)
	if err != nil {
		log.Fatal("Failed to create test user:", err)
	}

	// Create test repository
	var repoID string
	err = db.QueryRow(`
		INSERT INTO repositories (tenant_id, name, type, description, public_access, enable_indexing) 
		VALUES ($1, 'test-maven', 'maven', 'Test Maven repository for validation', false, true) 
		RETURNING repository_id
	`, tenantID).Scan(&repoID)
	if err != nil {
		log.Fatal("Failed to create test repository:", err)
	}

	fmt.Printf("✅ Test data created:\n")
	fmt.Printf("   Tenant ID: %s\n", tenantID)
	fmt.Printf("   User ID: %s\n", userID)
	fmt.Printf("   Repository ID: %s\n", repoID)

	fmt.Println("\n🎉 Enterprise schema is ready for production!")
}

func runMigrations(db *sql.DB) error {
	migrations := []string{
		// Enable required extensions
		`CREATE EXTENSION IF NOT EXISTS "uuid-ossp"`,
		`CREATE EXTENSION IF NOT EXISTS "pgcrypto"`,

		// Drop tables if they exist (for clean migration)
		`DROP TABLE IF EXISTS compliance_audits CASCADE`,
		`DROP TABLE IF EXISTS artifacts CASCADE`,
		`DROP TABLE IF EXISTS repositories CASCADE`,
		`DROP TABLE IF EXISTS users CASCADE`,
		`DROP TABLE IF EXISTS tenants CASCADE`,

		// Create enterprise-grade tenants table
		`CREATE TABLE tenants (
			tenant_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
			tenant_name VARCHAR(100) NOT NULL UNIQUE,
			contact_email VARCHAR(255) NOT NULL,
			logo_url TEXT,
			status VARCHAR(20) DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'suspended')),
			billing_plan VARCHAR(20) DEFAULT 'standard',
			max_storage_gb BIGINT DEFAULT 100,
			max_users INTEGER DEFAULT 5,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			CONSTRAINT tenants_email_format CHECK (contact_email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$'),
			CONSTRAINT tenants_name_length CHECK (LENGTH(tenant_name) >= 2)
		)`,

		// Create users table with enterprise security features
		`CREATE TABLE users (
			user_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			username VARCHAR(50) NOT NULL,
			email VARCHAR(255) NOT NULL,
			first_name VARCHAR(50),
			last_name VARCHAR(50),
			display_name VARCHAR(100),
			is_active BOOLEAN DEFAULT TRUE,
			is_email_verified BOOLEAN DEFAULT FALSE,
			password_hash VARCHAR(255),
			last_login TIMESTAMP WITH TIME ZONE,
			failed_login_attempts INTEGER DEFAULT 0,
			account_locked_until TIMESTAMP WITH TIME ZONE,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			CONSTRAINT users_tenant_username UNIQUE(tenant_id, username),
			CONSTRAINT users_tenant_email UNIQUE(tenant_id, email),
			CONSTRAINT users_email_format CHECK (email ~* '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'),
			CONSTRAINT users_username_length CHECK (LENGTH(username) >= 3),
			CONSTRAINT users_failed_attempts CHECK (failed_login_attempts >= 0 AND failed_login_attempts <= 10)
		)`,

		// Create repositories table with enterprise features
		`CREATE TABLE repositories (
			repository_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(20) NOT NULL CHECK (type IN ('maven', 'npm', 'docker', 'pypi', 'helm', 'generic')),
			repository_type VARCHAR(20),
			description TEXT,
			public_access BOOLEAN DEFAULT FALSE,
			enable_indexing BOOLEAN DEFAULT TRUE,
			max_size_gb BIGINT DEFAULT 100,
			retention_days INTEGER DEFAULT 365,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			CONSTRAINT repositories_tenant_name UNIQUE(tenant_id, name),
			CONSTRAINT repositories_name_format CHECK (name ~* '^[a-zA-Z0-9][a-zA-Z0-9._-]*[a-zA-Z0-9]$'),
			CONSTRAINT repositories_retention_valid CHECK (retention_days > 0 AND retention_days <= 365),
			CONSTRAINT repositories_size_valid CHECK (max_size_gb > 0 AND max_size_gb <= 1024)
		)`,

		// Create artifacts table with comprehensive features
		`CREATE TABLE artifacts (
			artifact_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
  			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE ON UPDATE CASCADE,
    		repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE ON UPDATE CASCADE,
			name VARCHAR(255) NOT NULL,
			version VARCHAR(50) NOT NULL,
			type VARCHAR(20) NOT NULL CHECK (type IN ('maven', 'npm', 'docker', 'pypi', 'helm', 'generic')),
			size BIGINT NOT NULL CHECK (size >= 0),
			checksum VARCHAR(255) NOT NULL,
			uploaded_by UUID NOT NULL REFERENCES users(user_id),
			uploaded_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			downloads BIGINT DEFAULT 0 CHECK (downloads >= 0),
			license VARCHAR(255),
			metadata JSONB,
			tags TEXT[],
			is_public BOOLEAN DEFAULT FALSE,
			is_vulnerable BOOLEAN DEFAULT FALSE,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			CONSTRAINT artifacts_tenant_repo_name_version UNIQUE(tenant_id, repository_id, name, version),
			CONSTRAINT artifacts_name_length CHECK (LENGTH(name) >= 1 AND LENGTH(name) <= 255),
			CONSTRAINT artifacts_version_length CHECK (LENGTH(version) >= 1 AND LENGTH(version) <= 50)
		)`,

		// Create supporting tables
		`CREATE TABLE compliance_audits (
			audit_id UUID DEFAULT gen_random_uuid() PRIMARY KEY,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'passed', 'failed', 'warning')),
			score INTEGER DEFAULT 0 CHECK (score >= 0 AND score <= 100),
			auditor VARCHAR(50) NOT NULL DEFAULT 'system',
			license_compliance VARCHAR(20) DEFAULT 'pending',
			security_scan VARCHAR(20) DEFAULT 'pending',
			code_quality VARCHAR(20) DEFAULT 'pending',
			data_privacy VARCHAR(20) DEFAULT 'pending',
			audited_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			last_audit TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			checks JSONB DEFAULT '{"licenseCompliance": "pending", "securityScan": "pending", "codeQuality": "pending", "dataPrivacy": "pending"}',
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
		)`,

		// Create indexes for performance
		`CREATE INDEX idx_tenants_status ON tenants(status) WHERE status = 'active'`,
		`CREATE INDEX idx_users_tenant_active ON users(tenant_id, is_active)`,
		`CREATE INDEX idx_users_email_lookup ON users(email) WHERE is_active = true`,
		`CREATE INDEX idx_repositories_tenant_type ON repositories(tenant_id, type)`,
		`CREATE INDEX idx_artifacts_tenant_repo ON artifacts(tenant_id, repository_id)`,
		`CREATE INDEX idx_artifacts_uploaded_by ON artifacts(uploaded_by)`,
		`CREATE INDEX idx_artifacts_name_version ON artifacts(name, version)`,
		`CREATE INDEX idx_artifacts_checksum ON artifacts(checksum)`,
		`CREATE INDEX idx_compliance_audits_artifact ON compliance_audits(artifact_id)`,
	}

	for _, migration := range migrations {
		if _, err := db.Exec(migration); err != nil {
			return fmt.Errorf("migration failed: %w", err)
		}
	}

	return nil
}
