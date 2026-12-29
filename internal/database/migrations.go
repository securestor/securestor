package database

// baselineStatements is schema version 1: every table, index, function and
// policy the application had when versioned migrations were introduced. All
// statements are idempotent, so the baseline can be applied to an empty
// database or one created by an older release that ran them on every boot.
//
// The baseline is frozen (see TestBaselineIsFrozen). Put new schema changes in
// a numbered file under schema/ instead; see schema/README.md.
func baselineStatements() []string {
	migrations := []string{
		// ============================================
		// CORE FUNCTION AND EXTENSIONS
		// ============================================
		`CREATE OR REPLACE FUNCTION update_updated_at_column()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		// ============================================
		// MULTI-TENANT CORE TABLES (UUID PKs)
		// ============================================

		// Tenants table - ROOT of all data
		`CREATE TABLE IF NOT EXISTS tenants (
			tenant_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			name VARCHAR(255) UNIQUE NOT NULL,
			slug VARCHAR(100) UNIQUE NOT NULL,
			description TEXT,
			contact_email VARCHAR(255),
			is_active BOOLEAN DEFAULT true,
			plan VARCHAR(50) DEFAULT 'basic',
			max_users INTEGER DEFAULT 10,
			max_repositories INTEGER DEFAULT 100,
			features TEXT[] DEFAULT '{}',
			settings JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Users table - tenant-scoped
		`CREATE TABLE IF NOT EXISTS users (
			user_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			username VARCHAR(255) NOT NULL,
			email VARCHAR(255) NOT NULL,
			first_name VARCHAR(100),
			last_name VARCHAR(100),
			display_name VARCHAR(255),
			password_hash VARCHAR(255),
			sub VARCHAR(255),
			is_active BOOLEAN DEFAULT true,
			is_email_verified BOOLEAN DEFAULT false,
			mfa_required BOOLEAN DEFAULT false,
			mfa_enforced_at TIMESTAMP,
			last_login_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, username),
			UNIQUE(tenant_id, email)
		)`,

		// User invites table - for managing user invitations
		`CREATE TABLE IF NOT EXISTS user_invites (
			id SERIAL PRIMARY KEY,
			email VARCHAR(255) NOT NULL,
			first_name VARCHAR(100),
			last_name VARCHAR(100),
			invited_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			invite_token VARCHAR(255) NOT NULL UNIQUE,
			accepted_at TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Create indexes for user_invites
		`CREATE INDEX IF NOT EXISTS idx_user_invites_email ON user_invites(email)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_token ON user_invites(invite_token)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_expires_at ON user_invites(expires_at)`,

		// Repositories table - tenant-scoped
		`CREATE TABLE IF NOT EXISTS repositories (
			repository_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(50) NOT NULL,
			description TEXT,
			public_access BOOLEAN DEFAULT false,
			enable_indexing BOOLEAN DEFAULT true,
			remote_url TEXT,
			status VARCHAR(20) DEFAULT 'active',
			settings JSONB DEFAULT '{}',
			enable_encryption BOOLEAN DEFAULT false,
			enable_replication BOOLEAN DEFAULT false,
			replication_targets JSONB DEFAULT '[]',
			sync_frequency VARCHAR(50),
			cloud_provider VARCHAR(50),
			cloud_region VARCHAR(100),
			cloud_config JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, name)
		)`,

		// Artifacts table - tenant-scoped, repository-scoped
		`CREATE TABLE IF NOT EXISTS artifacts (
			artifact_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			version VARCHAR(100) NOT NULL,
			type VARCHAR(50) NOT NULL,
			size BIGINT NOT NULL,
			checksum VARCHAR(255) NOT NULL,
			uploaded_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			downloads INTEGER DEFAULT 0,
			license VARCHAR(100),
			metadata JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, repository_id, name, version)
		)`,

		// Artifact Versions table
		`CREATE TABLE IF NOT EXISTS artifact_versions (
			version_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			version VARCHAR(100) NOT NULL,
			changes TEXT,
			released_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, artifact_id, version)
		)`,

		// Artifact Tags table
		`CREATE TABLE IF NOT EXISTS artifact_tags (
			tag_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			tag VARCHAR(100) NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, artifact_id, tag)
		)`,

		// Artifact Indexing table
		`CREATE TABLE IF NOT EXISTS artifact_indexing (
			indexing_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			index_status VARCHAR(50) NOT NULL DEFAULT 'pending' CHECK (index_status IN ('pending', 'indexing', 'completed', 'failed')),
			search_content TEXT,
			keywords TEXT[],
			indexed_at TIMESTAMP WITH TIME ZONE,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// ============================================
		// COMPLIANCE AND SECURITY TABLES
		// ============================================

		// Compliance Audits table
		`CREATE TABLE IF NOT EXISTS compliance_audits (
			audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			score INTEGER CHECK (score >= 0 AND score <= 100),
			auditor VARCHAR(255) NOT NULL DEFAULT 'system',
			license_compliance VARCHAR(50),
			security_scan VARCHAR(50),
			code_quality VARCHAR(50),
			data_privacy VARCHAR(50),
			audited_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Security Scans table
		`CREATE TABLE IF NOT EXISTS security_scans (
			scan_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL,
			scan_type VARCHAR(50) NOT NULL,
			priority VARCHAR(50) NOT NULL,
			vulnerability_scan BOOLEAN DEFAULT true,
			malware_scan BOOLEAN DEFAULT true,
			license_scan BOOLEAN DEFAULT true,
			dependency_scan BOOLEAN DEFAULT true,
			initiated_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			started_at TIMESTAMP NOT NULL,
			completed_at TIMESTAMP,
			duration INTEGER,
			error_message TEXT,
			metadata JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Scan Results table
		`CREATE TABLE IF NOT EXISTS scan_results (
			result_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			scan_id UUID NOT NULL REFERENCES security_scans(scan_id) ON DELETE CASCADE,
			overall_score INTEGER CHECK (overall_score >= 0 AND overall_score <= 100),
			risk_level VARCHAR(50) NOT NULL,
			summary TEXT,
			recommendations JSONB DEFAULT '{}',
			vulnerability_results JSONB DEFAULT '{}',
			malware_results JSONB DEFAULT '{}',
			license_results JSONB DEFAULT '{}',
			dependency_results JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Vulnerabilities table
		`CREATE TABLE IF NOT EXISTS vulnerabilities (
			vulnerability_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			scan_id UUID REFERENCES security_scans(scan_id) ON DELETE CASCADE,
			cve_id VARCHAR(50),
			severity VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
			title VARCHAR(255) NOT NULL,
			description TEXT,
			affected_package VARCHAR(255),
			affected_version VARCHAR(100),
			fixed_version VARCHAR(100),
			cvss_score DECIMAL(3,1) CHECK (cvss_score >= 0.0 AND cvss_score <= 10.0),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT vulnerabilities_cve_format CHECK (cve_id IS NULL OR cve_id ~* '^CVE-[0-9]{4}-[0-9]+$')
		)`,

		// ============================================
		// RBAC TABLES (User Roles and Permissions)
		// ============================================

		// Roles table
		`CREATE TABLE IF NOT EXISTS roles (
			role_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(50) NOT NULL,
			display_name VARCHAR(100),
			description TEXT,
			is_system_role BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, name)
		)`,

		// Permissions table
		`CREATE TABLE IF NOT EXISTS permissions (
			permission_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(100) NOT NULL,
			resource VARCHAR(50) NOT NULL,
			action VARCHAR(50) NOT NULL,
			description TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, resource, action)
		)`,

		// User Roles table (junction)
		`CREATE TABLE IF NOT EXISTS user_roles (
			user_role_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			role_id UUID NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
			assigned_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			assigned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			UNIQUE(tenant_id, user_id, role_id)
		)`,

		// Role Permissions table (junction)
		`CREATE TABLE IF NOT EXISTS role_permissions (
			role_perm_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			role_id UUID NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
			permission_id UUID NOT NULL REFERENCES permissions(permission_id) ON DELETE CASCADE,
			granted_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			granted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, role_id, permission_id)
		)`,

		// ============================================
		// OAUTH2 TABLES
		// ============================================

		// OAuth2 Scopes table
		`CREATE TABLE IF NOT EXISTS oauth2_scopes (
			scope_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			resource VARCHAR(255) NOT NULL,
			actions TEXT[] NOT NULL DEFAULT '{}',
			is_default BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, name)
		)`,

		// OAuth2 Clients table
		`CREATE TABLE IF NOT EXISTS oauth2_clients (
			client_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			client_secret TEXT NOT NULL,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			scope_restrictions TEXT[] DEFAULT '{}',
			redirect_uris TEXT[] DEFAULT '{}',
			is_active BOOLEAN DEFAULT true,
			is_confidential BOOLEAN DEFAULT true,
			token_endpoint_auth_method VARCHAR(50) DEFAULT 'client_secret_basic',
			grant_types TEXT[] DEFAULT '{client_credentials}',
			access_token_lifetime INTEGER DEFAULT 3600,
			refresh_token_lifetime INTEGER DEFAULT 7776000,
			created_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// OAuth2 Access Tokens table
		`CREATE TABLE IF NOT EXISTS oauth2_access_tokens (
			token_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			client_id UUID NOT NULL REFERENCES oauth2_clients(client_id) ON DELETE CASCADE,
			token_hash VARCHAR(128) UNIQUE NOT NULL,
			scope TEXT[] DEFAULT '{}',
			expires_at TIMESTAMP NOT NULL,
			is_revoked BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// OAuth2 Refresh Tokens table
		`CREATE TABLE IF NOT EXISTS oauth2_refresh_tokens (
			refresh_token_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			client_id UUID NOT NULL REFERENCES oauth2_clients(client_id) ON DELETE CASCADE,
			access_token_id UUID REFERENCES oauth2_access_tokens(token_id) ON DELETE CASCADE,
			token_hash VARCHAR(128) UNIQUE NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			is_revoked BOOLEAN DEFAULT false,
			is_used BOOLEAN DEFAULT false,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// ============================================
		// MFA TABLES
		// ============================================

		// MFA Methods table
		`CREATE TABLE IF NOT EXISTS mfa_methods (
			method_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(50) NOT NULL,
			display_name VARCHAR(100) NOT NULL,
			description TEXT,
			is_enabled BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, name)
		)`,

		// User MFA Settings
		`CREATE TABLE IF NOT EXISTS user_mfa_settings (
			mfa_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			is_mfa_enabled BOOLEAN DEFAULT false,
			backup_codes_generated_at TIMESTAMP,
			backup_codes_used_count INTEGER DEFAULT 0,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, user_id)
		)`,

		// User TOTP Secrets
		`CREATE TABLE IF NOT EXISTS user_totp_secrets (
			totp_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			secret_encrypted TEXT NOT NULL,
			is_verified BOOLEAN DEFAULT false,
			backup_codes TEXT[],
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			verified_at TIMESTAMP,
			last_used_at TIMESTAMP,
			UNIQUE(tenant_id, user_id)
		)`,

		// WebAuthn Credentials
		`CREATE TABLE IF NOT EXISTS webauthn_credentials (
			credential_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			cred_id TEXT NOT NULL,
			public_key TEXT NOT NULL,
			authenticator_data TEXT NOT NULL,
			sign_count BIGINT DEFAULT 0,
			name VARCHAR(100) NOT NULL,
			device_type VARCHAR(50),
			is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_used_at TIMESTAMP,
			UNIQUE(tenant_id, cred_id)
		)`,

		// MFA Recovery Codes
		`CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
			recovery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			code_hash TEXT NOT NULL,
			is_used BOOLEAN DEFAULT false,
			used_at TIMESTAMP,
			used_ip INET,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// ============================================
		// AUDIT AND LOGGING TABLES
		// ============================================

		// Audit Logs table (Migration 025: UUID-based with tenant support)
		`CREATE TABLE IF NOT EXISTS audit_logs (
			log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			event_type VARCHAR(100) NOT NULL,
			resource_type VARCHAR(100) NOT NULL,
			resource_id TEXT NOT NULL,
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			action VARCHAR(100) NOT NULL,
			old_value TEXT,
			new_value TEXT,
			ip_address INET,
			user_agent TEXT,
			success BOOLEAN DEFAULT true,
			error_msg TEXT,
			metadata JSONB DEFAULT '{}',
			timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// User Activity Summary
		`CREATE TABLE IF NOT EXISTS user_activity_summary (
			activity_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			first_login TIMESTAMP,
			last_login TIMESTAMP,
			total_logins INTEGER DEFAULT 0,
			total_downloads INTEGER DEFAULT 0,
			total_page_views INTEGER DEFAULT 0,
			total_api_calls INTEGER DEFAULT 0,
			last_ip_address INET,
			last_user_agent TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, user_id)
		)`,

		// Artifact Downloads
		`CREATE TABLE IF NOT EXISTS artifact_downloads (
			download_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			ip_address INET,
			user_agent TEXT,
			download_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			file_size BIGINT,
			download_duration_ms INTEGER,
			success BOOLEAN DEFAULT true,
			error_message TEXT
		)`,

		// ============================================
		// API KEY MANAGEMENT
		// ============================================

		// API Keys
		`CREATE TABLE IF NOT EXISTS api_keys (
			key_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			key_hash VARCHAR(128) NOT NULL UNIQUE,
			key_prefix VARCHAR(16) NOT NULL,
			scopes TEXT[] DEFAULT '{}',
			is_active BOOLEAN DEFAULT true,
			last_used_at TIMESTAMP,
			last_used_ip INET,
			usage_count BIGINT DEFAULT 0,
			rate_limit_per_hour INTEGER DEFAULT 1000,
			rate_limit_per_day INTEGER DEFAULT 10000,
			expires_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// API Key Usage Logs
		`CREATE TABLE IF NOT EXISTS api_key_usage_logs (
			usage_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			api_key_id UUID NOT NULL REFERENCES api_keys(key_id) ON DELETE CASCADE,
			endpoint VARCHAR(255) NOT NULL,
			method VARCHAR(10) NOT NULL,
			status_code INTEGER NOT NULL,
			response_time_ms INTEGER,
			request_size_bytes BIGINT,
			response_size_bytes BIGINT,
			ip_address INET,
			user_agent TEXT,
			used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// ============================================
		// COMPLIANCE AND GOVERNANCE TABLES
		// ============================================

		// Compliance Policies
		`CREATE TABLE IF NOT EXISTS compliance_policies (
			policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(100) NOT NULL,
			status VARCHAR(50) DEFAULT 'draft',
			rules TEXT,
			region VARCHAR(10) DEFAULT 'GLOBAL',
			created_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			description TEXT,
			enforced_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, name)
		)`,

		// ============================================
		// STORAGE TABLES
		// ============================================

		// Storage Metadata
		`CREATE TABLE IF NOT EXISTS storage_metadata (
			storage_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID UNIQUE NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			storage_backend VARCHAR(50) NOT NULL,
			storage_location JSONB NOT NULL,
			encryption_status VARCHAR(50) DEFAULT 'pending',
			erasure_coding JSONB,
			checksum VARCHAR(128),
			size BIGINT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_verified TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Storage Health Logs
		`CREATE TABLE IF NOT EXISTS storage_health_logs (
			health_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			backend_type VARCHAR(50) NOT NULL,
			backend_name VARCHAR(255),
			status VARCHAR(50) NOT NULL,
			response_time_ms INTEGER,
			available_space_bytes BIGINT,
			used_space_bytes BIGINT,
			total_space_bytes BIGINT,
			healthy_shards INTEGER DEFAULT 0,
			damaged_shards INTEGER DEFAULT 0,
			issues JSONB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Integrity Reports
		`CREATE TABLE IF NOT EXISTS integrity_reports (
			report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			storage_key VARCHAR(500) NOT NULL,
			status VARCHAR(50) NOT NULL,
			checksum_valid BOOLEAN DEFAULT true,
			erasure_code_valid BOOLEAN DEFAULT true,
			corrupted_shards JSONB,
			recoverable_shards INTEGER DEFAULT 0,
			required_shards INTEGER DEFAULT 0,
			repair_recommendation VARCHAR(50) DEFAULT 'none',
			last_verified TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			repair_attempted BOOLEAN DEFAULT false,
			repair_success BOOLEAN,
			repair_timestamp TIMESTAMP
		)`,

		// User Sessions table for session management
		`CREATE TABLE IF NOT EXISTS user_sessions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			ip_address VARCHAR(45),
			user_agent TEXT,
			is_active BOOLEAN DEFAULT true,
			expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
			last_activity TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// ============================================
		// INDEXES FOR PERFORMANCE
		// ============================================

		// Tenants indexes
		`CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_is_active ON tenants(is_active)`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_plan ON tenants(plan)`,

		// Users indexes
		`CREATE INDEX IF NOT EXISTS idx_users_tenant_id ON users(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_users_tenant_username ON users(tenant_id, username)`,
		`CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users(tenant_id, email)`,
		`CREATE INDEX IF NOT EXISTS idx_users_is_active ON users(is_active)`,

		// User Sessions indexes
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_is_active ON user_sessions(is_active)`,

		// Repositories indexes
		`CREATE INDEX IF NOT EXISTS idx_repositories_tenant_id ON repositories(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_repositories_tenant_name ON repositories(tenant_id, name)`,
		`CREATE INDEX IF NOT EXISTS idx_repositories_type ON repositories(type)`,
		`CREATE INDEX IF NOT EXISTS idx_repositories_status ON repositories(status)`,

		// Artifacts indexes
		`CREATE INDEX IF NOT EXISTS idx_artifacts_tenant_id ON artifacts(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_repository_id ON artifacts(repository_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_tenant_repo_name ON artifacts(tenant_id, repository_id, name, version)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_type ON artifacts(type)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_metadata ON artifacts USING GIN (metadata)`,

		// Artifact Indexing indexes
		`CREATE INDEX IF NOT EXISTS idx_artifact_indexing_tenant_id ON artifact_indexing(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_indexing_artifact_id ON artifact_indexing(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_indexing_status ON artifact_indexing(index_status)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_indexing_keywords ON artifact_indexing USING GIN(keywords)`,

		// Compliance Audits indexes
		`CREATE INDEX IF NOT EXISTS idx_compliance_audits_tenant_id ON compliance_audits(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audits_artifact_id ON compliance_audits(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audits_status ON compliance_audits(status)`,

		// Security Scans indexes
		`CREATE INDEX IF NOT EXISTS idx_security_scans_tenant_id ON security_scans(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_scans_artifact_id ON security_scans(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_scans_status ON security_scans(status)`,
		`CREATE INDEX IF NOT EXISTS idx_security_scans_started_at ON security_scans(started_at)`,

		// Scan Results indexes
		`CREATE INDEX IF NOT EXISTS idx_scan_results_tenant_id ON scan_results(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_results_risk_level ON scan_results(risk_level)`,

		// Vulnerabilities indexes
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_tenant_id ON vulnerabilities(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_artifact_id ON vulnerabilities(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_scan_id ON vulnerabilities(scan_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cve_id ON vulnerabilities(cve_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerabilities_created_at ON vulnerabilities(created_at)`,

		// Roles indexes
		`CREATE INDEX IF NOT EXISTS idx_roles_tenant_id ON roles(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_roles_tenant_name ON roles(tenant_id, name)`,

		// Permissions indexes
		`CREATE INDEX IF NOT EXISTS idx_permissions_tenant_id ON permissions(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_permissions_resource_action ON permissions(tenant_id, resource, action)`,

		// User Roles indexes
		`CREATE INDEX IF NOT EXISTS idx_user_roles_tenant_id ON user_roles(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_roles_user_id ON user_roles(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_roles_role_id ON user_roles(role_id)`,

		// Role Permissions indexes
		`CREATE INDEX IF NOT EXISTS idx_role_permissions_tenant_id ON role_permissions(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_role_permissions_role_id ON role_permissions(role_id)`,
		`CREATE INDEX IF NOT EXISTS idx_role_permissions_permission_id ON role_permissions(permission_id)`,

		// OAuth2 indexes
		`CREATE INDEX IF NOT EXISTS idx_oauth2_scopes_tenant_id ON oauth2_scopes(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_scopes_name ON oauth2_scopes(tenant_id, name)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_clients_tenant_id ON oauth2_clients(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_clients_active ON oauth2_clients(is_active)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_tenant_id ON oauth2_access_tokens(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_client_id ON oauth2_access_tokens(client_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_expires ON oauth2_access_tokens(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_tokens_revoked ON oauth2_access_tokens(is_revoked)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_refresh_tokens_tenant_id ON oauth2_refresh_tokens(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_refresh_tokens_client_id ON oauth2_refresh_tokens(client_id)`,
		`CREATE INDEX IF NOT EXISTS idx_oauth2_refresh_tokens_expires ON oauth2_refresh_tokens(expires_at)`,

		// MFA indexes
		`CREATE INDEX IF NOT EXISTS idx_mfa_methods_tenant_id ON mfa_methods(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_mfa_settings_tenant_id ON user_mfa_settings(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_mfa_settings_user_id ON user_mfa_settings(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_totp_secrets_tenant_id ON user_totp_secrets(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_totp_secrets_user_id ON user_totp_secrets(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_tenant_id ON webauthn_credentials(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user_id ON webauthn_credentials(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_tenant_id ON mfa_recovery_codes(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_user_id ON mfa_recovery_codes(user_id)`,

		// Audit Logs indexes (Migration 025: Enhanced for multi-tenant queries)
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_id ON audit_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_resource ON audit_logs(resource_type, resource_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs(event_type, timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_timestamp ON audit_logs(tenant_id, timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_event_type ON audit_logs(tenant_id, event_type)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant_user_id ON audit_logs(tenant_id, user_id)`,

		// User Activity indexes
		`CREATE INDEX IF NOT EXISTS idx_user_activity_tenant_id ON user_activity_summary(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activity_user_id ON user_activity_summary(user_id)`,

		// Artifact Downloads indexes
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_tenant_id ON artifact_downloads(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_artifact_id ON artifact_downloads(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_user_id ON artifact_downloads(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_timestamp ON artifact_downloads(download_timestamp)`,

		// API Keys indexes
		`CREATE INDEX IF NOT EXISTS idx_api_keys_tenant_id ON api_keys(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_api_keys_user_id ON api_keys(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_api_keys_is_active ON api_keys(is_active)`,
		`CREATE INDEX IF NOT EXISTS idx_api_keys_expires_at ON api_keys(expires_at)`,

		// API Key Usage indexes
		`CREATE INDEX IF NOT EXISTS idx_api_key_usage_logs_tenant_id ON api_key_usage_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_api_key_usage_logs_api_key_id ON api_key_usage_logs(api_key_id)`,
		`CREATE INDEX IF NOT EXISTS idx_api_key_usage_logs_used_at ON api_key_usage_logs(used_at)`,

		// Compliance Policies indexes
		`CREATE INDEX IF NOT EXISTS idx_compliance_policies_tenant_id ON compliance_policies(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_policies_type ON compliance_policies(type)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_policies_status ON compliance_policies(status)`,

		// Storage indexes
		`CREATE INDEX IF NOT EXISTS idx_storage_metadata_tenant_id ON storage_metadata(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_storage_metadata_artifact_id ON storage_metadata(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_storage_health_logs_tenant_id ON storage_health_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_storage_health_logs_backend_type ON storage_health_logs(backend_type)`,
		`CREATE INDEX IF NOT EXISTS idx_integrity_reports_tenant_id ON integrity_reports(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_integrity_reports_artifact_id ON integrity_reports(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_integrity_reports_status ON integrity_reports(status)`,

		// ============================================
		// TRIGGERS FOR AUTOMATIC TIMESTAMP UPDATES
		// ============================================

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_tenants_updated_at ON tenants;
			CREATE TRIGGER update_tenants_updated_at BEFORE UPDATE ON tenants
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_users_updated_at ON users;
			CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_repositories_updated_at ON repositories;
			CREATE TRIGGER update_repositories_updated_at BEFORE UPDATE ON repositories
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_artifacts_updated_at ON artifacts;
			CREATE TRIGGER update_artifacts_updated_at BEFORE UPDATE ON artifacts
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_artifact_versions_updated_at ON artifact_versions;
			CREATE TRIGGER update_artifact_versions_updated_at BEFORE UPDATE ON artifact_versions
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_compliance_audits_updated_at ON compliance_audits;
			CREATE TRIGGER update_compliance_audits_updated_at BEFORE UPDATE ON compliance_audits
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_security_scans_updated_at ON security_scans;
			CREATE TRIGGER update_security_scans_updated_at BEFORE UPDATE ON security_scans
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_scan_results_updated_at ON scan_results;
			CREATE TRIGGER update_scan_results_updated_at BEFORE UPDATE ON scan_results
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_roles_updated_at ON roles;
			CREATE TRIGGER update_roles_updated_at BEFORE UPDATE ON roles
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_user_mfa_settings_updated_at ON user_mfa_settings;
			CREATE TRIGGER update_user_mfa_settings_updated_at BEFORE UPDATE ON user_mfa_settings
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_user_totp_secrets_updated_at ON user_totp_secrets;
			CREATE TRIGGER update_user_totp_secrets_updated_at BEFORE UPDATE ON user_totp_secrets
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_oauth2_clients_updated_at ON oauth2_clients;
			CREATE TRIGGER update_oauth2_clients_updated_at BEFORE UPDATE ON oauth2_clients
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_api_keys_updated_at ON api_keys;
			CREATE TRIGGER update_api_keys_updated_at BEFORE UPDATE ON api_keys
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_compliance_policies_updated_at ON compliance_policies;
			CREATE TRIGGER update_compliance_policies_updated_at BEFORE UPDATE ON compliance_policies
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_storage_metadata_updated_at ON storage_metadata;
			CREATE TRIGGER update_storage_metadata_updated_at BEFORE UPDATE ON storage_metadata
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_user_activity_summary_updated_at ON user_activity_summary;
			CREATE TRIGGER update_user_activity_summary_updated_at BEFORE UPDATE ON user_activity_summary
				FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		// ============================================
		// REPLICATION SETTINGS (HA - High Availability)
		// ============================================
		// Tenant-level replication configuration defaults
		`CREATE TABLE IF NOT EXISTS tenant_replication_config (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL UNIQUE,
			enable_replication_default BOOLEAN DEFAULT true,
			default_quorum_size INT DEFAULT 2,
			sync_frequency_default VARCHAR(50) DEFAULT 'realtime',
			node_health_check_interval INT DEFAULT 30,
			failover_timeout INT DEFAULT 20,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT tenant_replication_config_fk_tenant 
				FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT valid_quorum_size CHECK (default_quorum_size >= 1 AND default_quorum_size <= 5),
			CONSTRAINT valid_health_check_interval CHECK (node_health_check_interval >= 10 AND node_health_check_interval <= 300),
			CONSTRAINT valid_failover_timeout CHECK (failover_timeout >= 5 AND failover_timeout <= 300)
		)`,

		// Global replication nodes registry
		`CREATE TABLE IF NOT EXISTS replication_nodes (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			node_name VARCHAR(255) NOT NULL,
			node_path VARCHAR(1024) NOT NULL,
			priority INT DEFAULT 1,
			is_active BOOLEAN DEFAULT true,
			last_health_check TIMESTAMP,
			is_healthy BOOLEAN DEFAULT true,
			health_status VARCHAR(50) DEFAULT 'unknown',
			storage_available_gb BIGINT,
			storage_total_gb BIGINT,
			error_count INT DEFAULT 0,
			response_time_ms INT DEFAULT 0,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT replication_nodes_fk_tenant 
				FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT replication_nodes_unique_name 
				UNIQUE(tenant_id, node_name),
			CONSTRAINT valid_priority CHECK (priority >= 1 AND priority <= 100)
		)`,

		// Audit trail for replication configuration changes
		`CREATE TABLE IF NOT EXISTS replication_config_history (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			repository_id UUID,
			entity_type VARCHAR(50) NOT NULL,
			change_type VARCHAR(50) NOT NULL,
			old_value JSONB,
			new_value JSONB,
			changed_by VARCHAR(255),
			ip_address VARCHAR(45),
			changed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT replication_config_history_fk_tenant 
				FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT replication_config_history_fk_repo 
				FOREIGN KEY (repository_id) REFERENCES repositories(repository_id) ON DELETE SET NULL,
			CONSTRAINT valid_entity_type CHECK (entity_type IN ('GLOBAL_CONFIG', 'REPO_CONFIG', 'NODE_CONFIG')),
			CONSTRAINT valid_change_type CHECK (change_type IN ('CREATE', 'UPDATE', 'DELETE'))
		)`,

		// Update repositories table to add replication settings
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			enable_replication BOOLEAN DEFAULT true`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			replication_node_ids UUID[] DEFAULT NULL`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			sync_frequency VARCHAR(50) DEFAULT 'realtime'`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			override_global_replication BOOLEAN DEFAULT false`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			custom_quorum_size INT`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			last_replication_sync TIMESTAMP`,
		`ALTER TABLE repositories ADD COLUMN IF NOT EXISTS 
			replication_status VARCHAR(50) DEFAULT 'not_configured'`,

		// Add constraints to repositories if not exists
		`DO $$ 
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'valid_sync_frequency') THEN
				ALTER TABLE repositories ADD CONSTRAINT valid_sync_frequency 
					CHECK (sync_frequency IN ('realtime', 'hourly', 'daily', 'weekly'));
			END IF;
		END $$`,

		`DO $$ 
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'valid_replication_status') THEN
				ALTER TABLE repositories ADD CONSTRAINT valid_replication_status 
					CHECK (replication_status IN ('not_configured', 'healthy', 'degraded', 'unhealthy', 'syncing'));
			END IF;
		END $$`,

		// Create indexes for performance
		`CREATE INDEX IF NOT EXISTS idx_tenant_replication_config_tenant 
			ON tenant_replication_config(tenant_id)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_nodes_tenant 
			ON replication_nodes(tenant_id)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_nodes_is_active 
			ON replication_nodes(tenant_id, is_active)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_config_history_tenant 
			ON replication_config_history(tenant_id)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_config_history_repo 
			ON replication_config_history(repository_id)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_config_history_changed_at 
			ON replication_config_history(changed_at DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_repositories_enable_replication 
			ON repositories(tenant_id, enable_replication)`,

		// Create function to update updated_at timestamp for replication config
		`CREATE OR REPLACE FUNCTION update_replication_config_updated_at()
			RETURNS TRIGGER AS $$
			BEGIN
				NEW.updated_at = CURRENT_TIMESTAMP;
				RETURN NEW;
			END;
			$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_tenant_replication_config_updated_at ON tenant_replication_config;
			CREATE TRIGGER trigger_update_tenant_replication_config_updated_at
				BEFORE UPDATE ON tenant_replication_config
				FOR EACH ROW
				EXECUTE FUNCTION update_replication_config_updated_at();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_replication_nodes_updated_at ON replication_nodes;
			CREATE TRIGGER trigger_update_replication_nodes_updated_at
				BEFORE UPDATE ON replication_nodes
				FOR EACH ROW
				EXECUTE FUNCTION update_replication_config_updated_at();
		END $$`,

		// Insert default replication config for existing tenants (if they don't have one)
		`INSERT INTO tenant_replication_config (tenant_id, enable_replication_default, default_quorum_size, sync_frequency_default)
			SELECT tenant_id, true, 2, 'realtime'
			FROM tenants
			WHERE tenant_id NOT IN (SELECT DISTINCT tenant_id FROM tenant_replication_config)
			ON CONFLICT DO NOTHING`,

		// Insert default replication nodes for existing tenants (if they don't have nodes)
		`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
			SELECT t.tenant_id, 'node1', '/app/storage/node1', 1, true, true
			FROM tenants t
			WHERE t.tenant_id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes)
			ON CONFLICT DO NOTHING`,

		`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
			SELECT t.tenant_id, 'node2', '/app/storage/node2', 2, true, true
			FROM tenants t
			WHERE t.tenant_id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes WHERE node_name = 'node2')
			ON CONFLICT DO NOTHING`,

		`INSERT INTO replication_nodes (tenant_id, node_name, node_path, priority, is_active, is_healthy)
			SELECT t.tenant_id, 'node3', '/app/storage/node3', 3, true, true
			FROM tenants t
			WHERE t.tenant_id NOT IN (SELECT DISTINCT tenant_id FROM replication_nodes WHERE node_name = 'node3')
			ON CONFLICT DO NOTHING`,

		// ============================================
		// UUID-BASED RBAC SYSTEM (Migration 019)
		// ============================================
		// Create UUID-based RBAC tables. Never drop tables here: migrations run on
		// every start, so a DROP would erase live data on each restart.

		// Roles table with UUID support
		`CREATE TABLE IF NOT EXISTS roles_uuid (
			role_id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id           UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			role_name           VARCHAR(50) NOT NULL,
			display_name        VARCHAR(100),
			description         TEXT,
			is_system_role      BOOLEAN DEFAULT FALSE,
			created_at          TIMESTAMP DEFAULT NOW(),
			updated_at          TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_id, role_name)
		)`,

		// Permissions table with UUID support
		`CREATE TABLE IF NOT EXISTS permissions_uuid (
			permission_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			permission_name     VARCHAR(100) NOT NULL,
			resource            VARCHAR(50) NOT NULL,
			action              VARCHAR(50) NOT NULL,
			description         TEXT,
			created_at          TIMESTAMP DEFAULT NOW(),
			UNIQUE(permission_name)
		)`,

		// User roles junction table
		`CREATE TABLE IF NOT EXISTS user_roles_uuid (
			user_id             UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			role_id             UUID NOT NULL REFERENCES roles_uuid(role_id) ON DELETE CASCADE,
			tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			assigned_by         UUID REFERENCES users(user_id),
			assigned_at         TIMESTAMP DEFAULT NOW(),
			expires_at          TIMESTAMP,
			PRIMARY KEY(user_id, role_id, tenant_id)
		)`,

		// Role permissions junction table
		`CREATE TABLE IF NOT EXISTS role_permissions_uuid (
			role_id             UUID NOT NULL REFERENCES roles_uuid(role_id) ON DELETE CASCADE,
			permission_id       UUID NOT NULL REFERENCES permissions_uuid(permission_id) ON DELETE CASCADE,
			tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			granted_at          TIMESTAMP DEFAULT NOW(),
			PRIMARY KEY(role_id, permission_id, tenant_id)
		)`,

		// User invites table with UUID support
		`CREATE TABLE IF NOT EXISTS user_invites_uuid (
			invite_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			email               VARCHAR(255) NOT NULL,
			first_name          VARCHAR(100),
			last_name           VARCHAR(100),
			invited_by          UUID NOT NULL REFERENCES users(user_id),
			invite_token        VARCHAR(255) UNIQUE NOT NULL,
			expires_at          TIMESTAMP NOT NULL,
			accepted_at         TIMESTAMP,
			created_at          TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_id, email)
		)`,

		// User invite roles junction table
		`CREATE TABLE IF NOT EXISTS user_invite_roles_uuid (
			invite_id           UUID NOT NULL REFERENCES user_invites_uuid(invite_id) ON DELETE CASCADE,
			role_id             UUID NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
			tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			PRIMARY KEY(invite_id, role_id, tenant_id)
		)`,

		// Indexes for performance
		`CREATE INDEX IF NOT EXISTS idx_roles_uuid_tenant ON roles_uuid(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_roles_uuid_user ON user_roles_uuid(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_roles_uuid_role ON user_roles_uuid(role_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_roles_uuid_tenant ON user_roles_uuid(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_role_permissions_uuid_role ON role_permissions_uuid(role_id)`,
		`CREATE INDEX IF NOT EXISTS idx_role_permissions_uuid_permission ON role_permissions_uuid(permission_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_uuid_email ON user_invites_uuid(email)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_uuid_token ON user_invites_uuid(invite_token)`,

		// Insert default permissions
		`INSERT INTO permissions_uuid (permission_name, resource, action, description) VALUES
			('artifacts.read', 'artifacts', 'read', 'Read access to artifacts'),
			('artifacts.write', 'artifacts', 'write', 'Write access to artifacts'),
			('artifacts.delete', 'artifacts', 'delete', 'Delete access to artifacts'),
			('repositories.read', 'repositories', 'read', 'Read access to repositories'),
			('repositories.write', 'repositories', 'write', 'Write access to repositories'),
			('repositories.delete', 'repositories', 'delete', 'Delete access to repositories'),
			('users.read', 'users', 'read', 'Read access to users'),
			('users.write', 'users', 'write', 'Write access to users'),
			('users.delete', 'users', 'delete', 'Delete access to users'),
			('system.admin', 'system', 'admin', 'Full system administration access')
		ON CONFLICT (permission_name) DO NOTHING`,

		// ============================================
		// MIGRATION 013: SECURITY POLICIES & SCANNING
		// ============================================

		// Security scanning policies per tenant
		`CREATE TABLE IF NOT EXISTS proxy_security_policies (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			critical_threshold INTEGER DEFAULT 0,
			high_threshold INTEGER DEFAULT 5,
			medium_threshold INTEGER DEFAULT 10,
			auto_block_enabled BOOLEAN DEFAULT true,
			quarantine_enabled BOOLEAN DEFAULT true,
			notify_on_violation BOOLEAN DEFAULT true,
			required_scanners TEXT[] DEFAULT '{"trivy", "grype"}',
			excluded_artifacts TEXT[] DEFAULT '{}',
			compliance_frameworks TEXT[] DEFAULT '{}',
			is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT unique_policy_name UNIQUE(name)
		)`,

		// Security scan results for proxied artifacts
		`CREATE TABLE IF NOT EXISTS proxy_security_scans (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			proxied_artifact_id UUID NOT NULL,
			remote_repository_id UUID NOT NULL,
			scan_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			scan_engine VARCHAR(100),
			scan_duration_seconds INTEGER,
			vulnerability_count INTEGER DEFAULT 0,
			critical_count INTEGER DEFAULT 0,
			high_count INTEGER DEFAULT 0,
			medium_count INTEGER DEFAULT 0,
			low_count INTEGER DEFAULT 0,
			scan_result_json TEXT,
			remediation_available BOOLEAN DEFAULT false,
			scan_status VARCHAR(50),
			action_taken VARCHAR(100),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Security scan findings and vulnerabilities
		`CREATE TABLE IF NOT EXISTS proxy_security_scan_findings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			scan_id UUID NOT NULL REFERENCES proxy_security_scans(id) ON DELETE CASCADE,
			artifact_id VARCHAR(255) NOT NULL,
			severity VARCHAR(50) NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
			cve_id VARCHAR(100),
			title VARCHAR(500) NOT NULL,
			description TEXT,
			package_name VARCHAR(255),
			installed_version VARCHAR(100),
			fixed_version VARCHAR(100),
			cvss_score FLOAT DEFAULT 0.0,
			epss_score FLOAT DEFAULT 0.0,
			source_url TEXT,
			is_remediatable BOOLEAN DEFAULT false,
			discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			acknowledged_at TIMESTAMP,
			resolved_at TIMESTAMP,
			metadata JSONB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Compliance audit trail
		`CREATE TABLE IF NOT EXISTS proxy_compliance_audits (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			artifact_id VARCHAR(255) NOT NULL,
			policy_id UUID NOT NULL REFERENCES proxy_security_policies(id) ON DELETE CASCADE,
			audit_type VARCHAR(100) NOT NULL,
			compliance_status VARCHAR(50) NOT NULL,
			framework VARCHAR(50),
			findings_count INTEGER DEFAULT 0,
			critical_findings INTEGER DEFAULT 0,
			high_findings INTEGER DEFAULT 0,
			medium_findings INTEGER DEFAULT 0,
			passed BOOLEAN,
			audit_details JSONB,
			auditor VARCHAR(255),
			audit_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Vulnerability acknowledgment log
		`CREATE TABLE IF NOT EXISTS proxy_vulnerability_waivers (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			finding_id UUID NOT NULL REFERENCES proxy_security_scan_findings(id) ON DELETE CASCADE,
			reason TEXT NOT NULL,
			approved_by VARCHAR(255) NOT NULL,
			valid_until TIMESTAMP NOT NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT unique_waiver_per_finding UNIQUE(finding_id)
		)`,

		// Vulnerability remediation tracking
		`CREATE TABLE IF NOT EXISTS proxy_vulnerability_remediations (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			finding_id UUID NOT NULL REFERENCES proxy_security_scan_findings(id) ON DELETE CASCADE,
			status VARCHAR(50) NOT NULL CHECK (status IN ('PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED')),
			target_version VARCHAR(100),
			remediation_plan TEXT,
			started_at TIMESTAMP,
			completed_at TIMESTAMP,
			assignee VARCHAR(255),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT unique_remediation_per_finding UNIQUE(finding_id)
		)`,

		// Create indexes for security policies
		`CREATE INDEX IF NOT EXISTS idx_security_policy_tenant ON proxy_security_policies(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_policy_active ON proxy_security_policies(is_active)`,

		// Create indexes for scan findings
		`CREATE INDEX IF NOT EXISTS idx_scan_finding_artifact ON proxy_security_scan_findings(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_finding_severity ON proxy_security_scan_findings(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_finding_cve ON proxy_security_scan_findings(cve_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_finding_resolved ON proxy_security_scan_findings(resolved_at)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_finding_discovered ON proxy_security_scan_findings(discovered_at DESC)`,

		// Create indexes for compliance audits
		`CREATE INDEX IF NOT EXISTS idx_compliance_audit_tenant ON proxy_compliance_audits(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audit_policy ON proxy_compliance_audits(policy_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audit_framework ON proxy_compliance_audits(framework)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audit_status ON proxy_compliance_audits(compliance_status)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_audit_timestamp ON proxy_compliance_audits(audit_timestamp DESC)`,

		// Create indexes for waivers and remediations
		`CREATE INDEX IF NOT EXISTS idx_waiver_tenant ON proxy_vulnerability_waivers(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_waiver_valid_until ON proxy_vulnerability_waivers(valid_until)`,
		`CREATE INDEX IF NOT EXISTS idx_remediation_tenant ON proxy_vulnerability_remediations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_remediation_status ON proxy_vulnerability_remediations(status)`,
		`CREATE INDEX IF NOT EXISTS idx_remediation_assigned ON proxy_vulnerability_remediations(assignee)`,

		// ============================================
		// MONITORING & ALERTING TABLES
		// ============================================

		// Alert rules for monitoring
		`CREATE TABLE IF NOT EXISTS proxy_alert_rules (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			metric VARCHAR(100) NOT NULL,
			operator VARCHAR(10) NOT NULL CHECK (operator IN ('<', '>', '<=', '>=', '==')),
			threshold FLOAT NOT NULL,
			duration_seconds INTEGER NOT NULL DEFAULT 60,
			enabled BOOLEAN DEFAULT true,
			notify_email VARCHAR(255),
			severity VARCHAR(50) NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT unique_alert_rule UNIQUE(tenant_id, name)
		)`,

		// Alert incidents log
		`CREATE TABLE IF NOT EXISTS proxy_alert_incidents (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id BIGINT,
			alert_rule_id UUID NOT NULL REFERENCES proxy_alert_rules(id) ON DELETE CASCADE,
			metric_value FLOAT NOT NULL,
			threshold FLOAT NOT NULL,
			status VARCHAR(50) NOT NULL CHECK (status IN ('TRIGGERED', 'RESOLVED', 'ACKNOWLEDGED')),
			triggered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			resolved_at TIMESTAMP,
			acknowledged_at TIMESTAMP,
			acknowledged_by VARCHAR(255),
			notes TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Create indexes for alert rules and incidents
		`CREATE INDEX IF NOT EXISTS idx_alert_rule_tenant ON proxy_alert_rules(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_rule_enabled ON proxy_alert_rules(enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_incident_tenant ON proxy_alert_incidents(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_incident_rule ON proxy_alert_incidents(alert_rule_id)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_incident_status ON proxy_alert_incidents(status)`,
		`CREATE INDEX IF NOT EXISTS idx_alert_incident_triggered ON proxy_alert_incidents(triggered_at DESC)`,

		// ============================================
		// SYSTEM MONITORING METRICS TABLES
		// ============================================

		// Cache Statistics Table
		`CREATE TABLE IF NOT EXISTS cache_statistics (
			id SERIAL PRIMARY KEY,
			timestamp TIMESTAMP NOT NULL DEFAULT NOW(),
			l1_hits BIGINT DEFAULT 0,
			l1_misses BIGINT DEFAULT 0,
			l2_hits BIGINT DEFAULT 0,
			l2_misses BIGINT DEFAULT 0,
			l3_hits BIGINT DEFAULT 0,
			l3_misses BIGINT DEFAULT 0,
			l1_size_mb DECIMAL(10,2) DEFAULT 0,
			l2_size_gb DECIMAL(10,2) DEFAULT 0,
			l3_size_gb DECIMAL(10,2) DEFAULT 0,
			l1_latency_ms DECIMAL(10,2) DEFAULT 0,
			l2_latency_ms DECIMAL(10,2) DEFAULT 0,
			l3_latency_ms DECIMAL(10,2) DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cache_statistics_timestamp ON cache_statistics(timestamp DESC)`,

		// Performance Metrics Table
		`CREATE TABLE IF NOT EXISTS performance_metrics (
			id SERIAL PRIMARY KEY,
			timestamp TIMESTAMP NOT NULL DEFAULT NOW(),
			request_count INTEGER DEFAULT 0,
			error_count INTEGER DEFAULT 0,
			response_time_ms DECIMAL(10,2) DEFAULT 0,
			bandwidth_mb DECIMAL(10,2) DEFAULT 0,
			created_at TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_performance_metrics_timestamp ON performance_metrics(timestamp DESC)`,

		// System Alerts Table (for monitoring dashboard)
		`CREATE TABLE IF NOT EXISTS system_alerts (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			alert_type VARCHAR(100) NOT NULL,
			severity VARCHAR(20) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
			message TEXT NOT NULL,
			repository_id UUID,
			status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'acknowledged', 'resolved')),
			created_at TIMESTAMP DEFAULT NOW(),
			resolved_at TIMESTAMP,
			metadata JSONB
		)`,

		`CREATE INDEX IF NOT EXISTS idx_system_alerts_status ON system_alerts(status)`,
		`CREATE INDEX IF NOT EXISTS idx_system_alerts_severity ON system_alerts(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_system_alerts_created_at ON system_alerts(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_system_alerts_repository_id ON system_alerts(repository_id)`,

		// ============================================
		// REMOTE REPOSITORY PROXY TABLES
		// ============================================

		// Remote Repository Configuration
		`CREATE TABLE IF NOT EXISTS remote_repositories (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(50) NOT NULL CHECK (type IN ('maven', 'docker', 'pypi', 'helm', 'npm')),
			remote_url TEXT NOT NULL,
			
			-- Authentication
			auth_type VARCHAR(50) DEFAULT 'none' CHECK (auth_type IN ('none', 'basic', 'bearer', 'apikey')),
			auth_username VARCHAR(255),
			auth_password_encrypted TEXT,
			auth_token_encrypted TEXT,
			
			-- Cache Configuration
			cache_enabled BOOLEAN DEFAULT true,
			cache_ttl_seconds INTEGER DEFAULT 86400,
			cache_max_size_bytes BIGINT DEFAULT 10737418240,
			cache_eviction_policy VARCHAR(20) DEFAULT 'LRU' CHECK (cache_eviction_policy IN ('LRU', 'LFU', 'FIFO')),
			
			-- Health Status
			health_status VARCHAR(20) DEFAULT 'unknown' CHECK (health_status IN ('healthy', 'degraded', 'offline', 'unknown')),
			last_health_check TIMESTAMP,
			last_response_time_ms INTEGER,
			consecutive_failures INTEGER DEFAULT 0,
			
			-- Metadata
			description TEXT,
			is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			
			UNIQUE(tenant_id, name)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_remote_repos_tenant ON remote_repositories(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_remote_repos_type ON remote_repositories(type)`,
		`CREATE INDEX IF NOT EXISTS idx_remote_repos_active ON remote_repositories(is_active)`,

		// Cache Statistics for Remote Repositories
		`CREATE TABLE IF NOT EXISTS remote_cache_stats (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			repository_id UUID NOT NULL REFERENCES remote_repositories(id) ON DELETE CASCADE,
			
			-- Time bucket for aggregation
			time_bucket TIMESTAMP NOT NULL,
			
			-- Cache hit/miss metrics
			l1_hits INTEGER DEFAULT 0,
			l1_misses INTEGER DEFAULT 0,
			l2_hits INTEGER DEFAULT 0,
			l2_misses INTEGER DEFAULT 0,
			l3_hits INTEGER DEFAULT 0,
			l3_misses INTEGER DEFAULT 0,
			remote_fetches INTEGER DEFAULT 0,
			
			-- Performance metrics
			avg_response_time_ms INTEGER,
			total_bandwidth_bytes BIGINT DEFAULT 0,
			bandwidth_saved_bytes BIGINT DEFAULT 0,
			
			-- Cache size metrics
			l1_cache_size_bytes BIGINT DEFAULT 0,
			l2_cache_size_bytes BIGINT DEFAULT 0,
			l3_cache_size_bytes BIGINT DEFAULT 0,
			
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			
			UNIQUE(repository_id, time_bucket)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_remote_cache_stats_repo ON remote_cache_stats(repository_id, time_bucket DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_remote_cache_stats_time ON remote_cache_stats(time_bucket DESC)`,

		// Artifact Downloads Log for Remote Repositories
		`CREATE TABLE IF NOT EXISTS remote_artifact_downloads (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			repository_id UUID NOT NULL REFERENCES remote_repositories(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Artifact details
			artifact_path TEXT NOT NULL,
			artifact_size_bytes BIGINT,
			artifact_type VARCHAR(50),
			
			-- Cache and performance details
			cache_source VARCHAR(20) CHECK (cache_source IN ('redis', 'disk', 'cloud', 'remote')),
			cache_hit BOOLEAN DEFAULT false,
			response_time_ms INTEGER,
			
			-- Client information
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			client_ip INET,
			user_agent TEXT,
			
			-- Security scan information
			security_scan_queued BOOLEAN DEFAULT false,
			security_scan_completed BOOLEAN DEFAULT false,
			vulnerabilities_found INTEGER DEFAULT 0,
			
			downloaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_repo ON remote_artifact_downloads(repository_id, downloaded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_tenant ON remote_artifact_downloads(tenant_id, downloaded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_user ON remote_artifact_downloads(user_id, downloaded_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_downloads_cache ON remote_artifact_downloads(cache_hit, downloaded_at DESC)`,

		// ============================================
		// CACHE MANAGEMENT & SECURITY SCANNING
		// ============================================

		// Cached Artifacts - Track all cached items across L1/L2/L3
		`CREATE TABLE IF NOT EXISTS cached_artifacts (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			
			-- Artifact identification
			artifact_path TEXT NOT NULL,
			artifact_type VARCHAR(50) NOT NULL,
			artifact_name VARCHAR(255),
			artifact_version VARCHAR(100),
			
			-- Cache information
			cache_level VARCHAR(10) NOT NULL CHECK (cache_level IN ('L1', 'L2', 'L3')),
			cache_key VARCHAR(500) NOT NULL,
			size_bytes BIGINT NOT NULL,
			
			-- Performance metrics
			hit_count INTEGER DEFAULT 0,
			miss_count INTEGER DEFAULT 0,
			last_accessed TIMESTAMP,
			
			-- Security and integrity
			checksum VARCHAR(128),
			checksum_algorithm VARCHAR(20) DEFAULT 'sha256',
			encryption_enabled BOOLEAN DEFAULT false,
			encryption_key_id VARCHAR(100),
			
			-- Scan status
			scan_status VARCHAR(50) DEFAULT 'pending' CHECK (scan_status IN ('pending', 'queued', 'scanning', 'completed', 'failed', 'quarantined')),
			scan_results_id UUID,
			last_scan_at TIMESTAMP,
			next_scan_at TIMESTAMP,
			vulnerabilities_count INTEGER DEFAULT 0,
			critical_vulnerabilities INTEGER DEFAULT 0,
			high_vulnerabilities INTEGER DEFAULT 0,
			medium_vulnerabilities INTEGER DEFAULT 0,
			low_vulnerabilities INTEGER DEFAULT 0,
			
			-- Quarantine status
			is_quarantined BOOLEAN DEFAULT false,
			quarantine_reason TEXT,
			quarantined_at TIMESTAMP,
			quarantined_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			
			-- Metadata
			metadata JSONB DEFAULT '{}',
			origin_url TEXT,
			origin_repository VARCHAR(255),
			
			-- Lifecycle
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			expiry_at TIMESTAMP,
			
			CONSTRAINT unique_artifact_cache_key UNIQUE (cache_key, cache_level, tenant_id)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_tenant ON cached_artifacts(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_type ON cached_artifacts(artifact_type, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_cache_level ON cached_artifacts(cache_level, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_scan_status ON cached_artifacts(scan_status, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_last_accessed ON cached_artifacts(last_accessed DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_created_at ON cached_artifacts(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_checksum ON cached_artifacts(checksum)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_quarantined ON cached_artifacts(is_quarantined, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_next_scan ON cached_artifacts(next_scan_at)`,

		// Cache Access Logs - Detailed access tracking
		`CREATE TABLE IF NOT EXISTS cache_access_logs (
			id BIGSERIAL PRIMARY KEY,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			cached_artifact_id UUID REFERENCES cached_artifacts(id) ON DELETE CASCADE,
			
			-- Access details
			accessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			access_type VARCHAR(20) DEFAULT 'read' CHECK (access_type IN ('read', 'write', 'delete', 'scan')),
			hit BOOLEAN NOT NULL,
			response_time_ms INTEGER,
			cache_source VARCHAR(10) CHECK (cache_source IN ('L1', 'L2', 'L3', 'remote')),
			
			-- Client information
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			client_ip INET,
			user_agent TEXT,
			
			-- Result
			status_code INTEGER,
			bytes_transferred BIGINT,
			error_message TEXT
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cache_access_logs_accessed_at ON cache_access_logs(accessed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_access_logs_artifact ON cache_access_logs(cached_artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_access_logs_tenant ON cache_access_logs(tenant_id, accessed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_access_logs_user ON cache_access_logs(user_id, accessed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_access_logs_hit ON cache_access_logs(hit, accessed_at DESC)`,

		// Scan Queue - Priority-based scanning
		`CREATE TABLE IF NOT EXISTS scan_queue (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			cached_artifact_id UUID REFERENCES cached_artifacts(id) ON DELETE CASCADE,
			
			-- Artifact details
			artifact_path TEXT NOT NULL,
			artifact_type VARCHAR(50) NOT NULL,
			file_path TEXT,
			
			-- Queue management
			priority INTEGER DEFAULT 50 CHECK (priority >= 0 AND priority <= 100),
			status VARCHAR(50) DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'completed', 'failed', 'cancelled')),
			
			-- Scan configuration
			scan_config JSONB DEFAULT '{}',
			scanners_requested TEXT[] DEFAULT '{}',
			scan_type VARCHAR(50) DEFAULT 'full' CHECK (scan_type IN ('quick', 'full', 'deep', 'compliance')),
			
			-- Timing
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			started_at TIMESTAMP,
			completed_at TIMESTAMP,
			estimated_duration_ms INTEGER,
			actual_duration_ms INTEGER,
			
			-- Retry management
			retry_count INTEGER DEFAULT 0,
			max_retries INTEGER DEFAULT 3,
			last_error TEXT,
			
			-- Worker assignment
			worker_id VARCHAR(100),
			assigned_at TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_scan_queue_status ON scan_queue(status, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_queue_priority ON scan_queue(priority DESC, created_at ASC) WHERE status = 'queued'`,
		`CREATE INDEX IF NOT EXISTS idx_scan_queue_artifact ON scan_queue(cached_artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_queue_tenant ON scan_queue(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_queue_worker ON scan_queue(worker_id, status)`,

		// Scan History - Audit trail
		`CREATE TABLE IF NOT EXISTS scan_history (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			cached_artifact_id UUID REFERENCES cached_artifacts(id) ON DELETE CASCADE,
			scan_queue_id UUID REFERENCES scan_queue(id) ON DELETE SET NULL,
			
			-- Artifact identification
			artifact_path TEXT NOT NULL,
			checksum VARCHAR(128),
			
			-- Scan execution
			scan_type VARCHAR(50),
			scanners_used TEXT[],
			scan_started_at TIMESTAMP NOT NULL,
			scan_completed_at TIMESTAMP,
			scan_duration_ms INTEGER,
			
			-- Results summary
			vulnerabilities_found INTEGER DEFAULT 0,
			critical_count INTEGER DEFAULT 0,
			high_count INTEGER DEFAULT 0,
			medium_count INTEGER DEFAULT 0,
			low_count INTEGER DEFAULT 0,
			info_count INTEGER DEFAULT 0,
			
			-- Detailed results
			scan_result JSONB DEFAULT '{}',
			cve_list TEXT[],
			malware_detected BOOLEAN DEFAULT false,
			secrets_detected BOOLEAN DEFAULT false,
			license_issues BOOLEAN DEFAULT false,
			
			-- Policy evaluation
			policy_violations JSONB DEFAULT '[]',
			compliance_status VARCHAR(50),
			risk_score INTEGER,
			
			-- Actions taken
			action_taken VARCHAR(50) CHECK (action_taken IN ('none', 'alert', 'quarantine', 'block', 'delete')),
			action_reason TEXT,
			
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_scan_history_artifact ON scan_history(cached_artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_history_checksum ON scan_history(checksum)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_history_completed ON scan_history(scan_completed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_history_tenant ON scan_history(tenant_id, scan_completed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_history_vulnerabilities ON scan_history(vulnerabilities_found DESC)`,

		// Quarantine Records - Isolated artifacts
		`CREATE TABLE IF NOT EXISTS quarantine_records (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			cached_artifact_id UUID NOT NULL REFERENCES cached_artifacts(id) ON DELETE CASCADE,
			
			-- Quarantine details
			reason TEXT NOT NULL,
			severity VARCHAR(20) CHECK (severity IN ('low', 'medium', 'high', 'critical')),
			quarantine_type VARCHAR(50) CHECK (quarantine_type IN ('manual', 'policy', 'scan_result', 'malware', 'vulnerability')),
			
			-- Evidence
			scan_history_id UUID REFERENCES scan_history(id) ON DELETE SET NULL,
			cve_ids TEXT[],
			threat_indicators JSONB DEFAULT '{}',
			
			-- Management
			quarantined_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			quarantined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			
			-- Resolution
			status VARCHAR(50) DEFAULT 'active' CHECK (status IN ('active', 'released', 'deleted', 'expired')),
			released_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			released_at TIMESTAMP,
			release_reason TEXT,
			
			-- Auto-actions
			auto_delete_at TIMESTAMP,
			notification_sent BOOLEAN DEFAULT false,
			
			notes TEXT
		)`,

		`CREATE INDEX IF NOT EXISTS idx_quarantine_records_tenant ON quarantine_records(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_quarantine_records_artifact ON quarantine_records(cached_artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_quarantine_records_status ON quarantine_records(status, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_quarantine_records_severity ON quarantine_records(severity, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_quarantine_records_quarantined_at ON quarantine_records(quarantined_at DESC)`,

		// Cache Policies - Automated rules
		`CREATE TABLE IF NOT EXISTS cache_policies (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Policy identification
			name VARCHAR(255) NOT NULL,
			description TEXT,
			policy_type VARCHAR(50) CHECK (policy_type IN ('scan', 'retention', 'quarantine', 'access', 'compliance')),
			
			-- Rules
			conditions JSONB NOT NULL,
			actions JSONB NOT NULL,
			
			-- Scope
			artifact_types TEXT[],
			cache_levels TEXT[],
			
			-- Status
			enabled BOOLEAN DEFAULT true,
			priority INTEGER DEFAULT 50,
			
			-- Scheduling
			schedule_type VARCHAR(50) CHECK (schedule_type IN ('immediate', 'scheduled', 'periodic')),
			schedule_cron VARCHAR(100),
			
			created_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cache_policies_tenant ON cache_policies(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_policies_type ON cache_policies(policy_type, tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_policies_enabled ON cache_policies(enabled, tenant_id)`,

		// Cache Audit Logs - Compliance tracking
		`CREATE TABLE IF NOT EXISTS cache_audit_logs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			cached_artifact_id UUID REFERENCES cached_artifacts(id) ON DELETE SET NULL,
			
			-- Event details
			event_type VARCHAR(100) NOT NULL,
			event_category VARCHAR(50) CHECK (event_category IN ('access', 'modification', 'scan', 'quarantine', 'policy', 'system')),
			severity VARCHAR(20) DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'error', 'critical')),
			
			-- Actor
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			user_email VARCHAR(255),
			user_ip INET,
			
			-- Details
			description TEXT,
			before_state JSONB,
			after_state JSONB,
			metadata JSONB DEFAULT '{}',
			
			-- Context
			policy_id UUID REFERENCES cache_policies(id) ON DELETE SET NULL,
			scan_id UUID REFERENCES scan_history(id) ON DELETE SET NULL,
			
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cache_audit_logs_tenant ON cache_audit_logs(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_audit_logs_artifact ON cache_audit_logs(cached_artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_audit_logs_user ON cache_audit_logs(user_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_audit_logs_event ON cache_audit_logs(event_type, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_audit_logs_severity ON cache_audit_logs(severity, created_at DESC)`,

		// ============================================
		// MATERIALIZED VIEWS FOR PERFORMANCE
		// ============================================

		// Drop and recreate cache_statistics materialized view with tenant_id
		`DROP MATERIALIZED VIEW IF EXISTS cache_stats_by_artifact CASCADE`,

		// Cache Statistics Dashboard
		`CREATE MATERIALIZED VIEW cache_stats_by_artifact AS
		SELECT 
			ca.tenant_id,
			ca.artifact_type,
			ca.cache_level,
			COUNT(*) as total_items,
			SUM(ca.size_bytes) as total_size_bytes,
			SUM(ca.hit_count) as total_hits,
			SUM(ca.miss_count) as total_misses,
			CASE 
				WHEN (SUM(ca.hit_count) + SUM(ca.miss_count)) > 0 
				THEN ROUND((SUM(ca.hit_count)::numeric / (SUM(ca.hit_count) + SUM(ca.miss_count))::numeric) * 100, 2)
				ELSE 0 
			END as hit_rate_percentage,
			MAX(ca.last_accessed) as last_activity,
			COUNT(CASE WHEN ca.scan_status = 'completed' THEN 1 END) as scanned_items,
			COUNT(CASE WHEN ca.scan_status = 'pending' THEN 1 END) as pending_scans,
			COUNT(CASE WHEN ca.scan_status = 'scanning' THEN 1 END) as scanning_items,
			COUNT(CASE WHEN ca.scan_status = 'failed' THEN 1 END) as failed_scans,
			COUNT(CASE WHEN ca.is_quarantined THEN 1 END) as quarantined_items,
			SUM(ca.vulnerabilities_count) as total_vulnerabilities,
			SUM(ca.critical_vulnerabilities) as total_critical,
			SUM(ca.high_vulnerabilities) as total_high,
			NOW() as last_refreshed
		FROM cached_artifacts ca
		GROUP BY ca.tenant_id, ca.artifact_type, ca.cache_level`,

		`CREATE UNIQUE INDEX IF NOT EXISTS idx_cache_stats_by_artifact_unique ON cache_stats_by_artifact (tenant_id, artifact_type, cache_level)`,

		// ============================================
		// HELPER FUNCTIONS
		// ============================================

		// Function to track cache access
		`CREATE OR REPLACE FUNCTION track_cache_access(
			p_tenant_id UUID,
			p_artifact_path TEXT,
			p_cache_level VARCHAR(10),
			p_hit BOOLEAN,
			p_response_time_ms INTEGER,
			p_cache_source VARCHAR(10),
			p_client_ip INET,
			p_user_agent TEXT,
			p_user_id UUID
		)
		RETURNS UUID AS $$
		DECLARE
			v_cached_artifact_id UUID;
		BEGIN
			-- Find or create cached artifact record
			INSERT INTO cached_artifacts (tenant_id, artifact_path, artifact_type, cache_level, size_bytes, last_accessed, cache_key)
			VALUES (
				p_tenant_id,
				p_artifact_path, 
				split_part(p_artifact_path, '/', 1),
				p_cache_level,
				0,
				NOW(),
				p_artifact_path || ':' || p_cache_level
			)
			ON CONFLICT (cache_key, cache_level, tenant_id) 
			DO UPDATE SET 
				last_accessed = NOW(),
				hit_count = cached_artifacts.hit_count + CASE WHEN p_hit THEN 1 ELSE 0 END,
				miss_count = cached_artifacts.miss_count + CASE WHEN p_hit THEN 0 ELSE 1 END
			RETURNING id INTO v_cached_artifact_id;
			
			-- Log the access
			INSERT INTO cache_access_logs (
				tenant_id,
				cached_artifact_id,
				accessed_at,
				hit,
				response_time_ms,
				cache_source,
				client_ip,
				user_agent,
				user_id,
				access_type,
				status_code
			) VALUES (
				p_tenant_id,
				v_cached_artifact_id,
				NOW(),
				p_hit,
				p_response_time_ms,
				p_cache_source,
				p_client_ip,
				p_user_agent,
				p_user_id,
				'read',
				200
			);
			
			RETURN v_cached_artifact_id;
		END;
		$$ LANGUAGE plpgsql`,

		// Function to queue scan
		`CREATE OR REPLACE FUNCTION queue_cache_scan(
			p_tenant_id UUID,
			p_cached_artifact_id UUID,
			p_priority INTEGER DEFAULT 50,
			p_scan_type VARCHAR(50) DEFAULT 'full'
		)
		RETURNS UUID AS $$
		DECLARE
			v_scan_id UUID;
			v_artifact_path TEXT;
			v_artifact_type VARCHAR(50);
		BEGIN
			-- Get artifact info
			SELECT artifact_path, artifact_type 
			INTO v_artifact_path, v_artifact_type
			FROM cached_artifacts 
			WHERE id = p_cached_artifact_id;
			
			-- Create scan job
			INSERT INTO scan_queue (
				tenant_id,
				cached_artifact_id,
				artifact_path,
				artifact_type,
				priority,
				status,
				scan_type
			) VALUES (
				p_tenant_id,
				p_cached_artifact_id,
				v_artifact_path,
				v_artifact_type,
				p_priority,
				'queued',
				p_scan_type
			)
			RETURNING id INTO v_scan_id;
			
			-- Update artifact scan status
			UPDATE cached_artifacts
			SET 
				scan_status = 'queued',
				updated_at = NOW()
			WHERE id = p_cached_artifact_id;
			
			RETURN v_scan_id;
		END;
		$$ LANGUAGE plpgsql`,

		// Function to quarantine artifact
		`CREATE OR REPLACE FUNCTION quarantine_artifact(
			p_tenant_id UUID,
			p_cached_artifact_id UUID,
			p_reason TEXT,
			p_severity VARCHAR(20),
			p_quarantine_type VARCHAR(50),
			p_user_id UUID,
			p_scan_history_id UUID DEFAULT NULL,
			p_cve_ids TEXT[] DEFAULT NULL
		)
		RETURNS UUID AS $$
		DECLARE
			v_quarantine_id UUID;
		BEGIN
			-- Create quarantine record
			INSERT INTO quarantine_records (
				tenant_id,
				cached_artifact_id,
				reason,
				severity,
				quarantine_type,
				quarantined_by,
				scan_history_id,
				cve_ids,
				status
			) VALUES (
				p_tenant_id,
				p_cached_artifact_id,
				p_reason,
				p_severity,
				p_quarantine_type,
				p_user_id,
				p_scan_history_id,
				p_cve_ids,
				'active'
			)
			RETURNING id INTO v_quarantine_id;
			
			-- Update artifact
			UPDATE cached_artifacts
			SET 
				is_quarantined = true,
				quarantine_reason = p_reason,
				quarantined_at = NOW(),
				quarantined_by = p_user_id,
				scan_status = 'quarantined',
				updated_at = NOW()
			WHERE id = p_cached_artifact_id;
			
			-- Audit log
			INSERT INTO cache_audit_logs (
				tenant_id,
				cached_artifact_id,
				event_type,
				event_category,
				severity,
				user_id,
				description,
				metadata
			) VALUES (
				p_tenant_id,
				p_cached_artifact_id,
				'artifact_quarantined',
				'quarantine',
				p_severity,
				p_user_id,
				p_reason,
				jsonb_build_object(
					'quarantine_id', v_quarantine_id,
					'quarantine_type', p_quarantine_type,
					'scan_history_id', p_scan_history_id
				)
			);
			
			RETURN v_quarantine_id;
		END;
		$$ LANGUAGE plpgsql`,

		// Function to refresh cache statistics
		`CREATE OR REPLACE FUNCTION refresh_cache_statistics()
		RETURNS VOID AS $$
		BEGIN
			REFRESH MATERIALIZED VIEW CONCURRENTLY cache_stats_by_artifact;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_cached_artifacts_updated_at ON cached_artifacts;
			CREATE TRIGGER update_cached_artifacts_updated_at
			BEFORE UPDATE ON cached_artifacts
			FOR EACH ROW
			EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS update_cache_policies_updated_at ON cache_policies;
			CREATE TRIGGER update_cache_policies_updated_at
			BEFORE UPDATE ON cache_policies
			FOR EACH ROW
			EXECUTE FUNCTION update_updated_at_column();
		END $$`,

		// ============================================
		// MIGRATION 021: ADD TENANT_ID TO CACHED_ARTIFACTS
		// ============================================
		// Note: tenant_id column may already exist from previous runs, using IF NOT EXISTS

		// Add tenant_id to cached_artifacts
		`ALTER TABLE cached_artifacts 
		ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE`,

		// Create index for tenant filtering
		`CREATE INDEX IF NOT EXISTS idx_cached_artifacts_tenant ON cached_artifacts(tenant_id)`,

		// Update existing records to default tenant (if any)
		`DO $$
		DECLARE
			default_tenant_id UUID;
		BEGIN
			SELECT tenant_id INTO default_tenant_id FROM tenants ORDER BY created_at ASC LIMIT 1;
			
			IF default_tenant_id IS NOT NULL THEN
				UPDATE cached_artifacts 
				SET tenant_id = default_tenant_id 
				WHERE tenant_id IS NULL;
			END IF;
		END $$`,

		// Make tenant_id NOT NULL after backfilling
		`DO $$
		BEGIN
			IF EXISTS (SELECT 1 FROM information_schema.columns 
					   WHERE table_name = 'cached_artifacts' 
					   AND column_name = 'tenant_id' 
					   AND is_nullable = 'YES') THEN
				ALTER TABLE cached_artifacts ALTER COLUMN tenant_id SET NOT NULL;
			END IF;
		END $$`,

		// Update unique constraint to include tenant_id
		`ALTER TABLE cached_artifacts DROP CONSTRAINT IF EXISTS unique_artifact_cache_key`,
		`ALTER TABLE cached_artifacts DROP CONSTRAINT IF EXISTS unique_artifact_path_tenant`,
		`ALTER TABLE cached_artifacts 
		ADD CONSTRAINT unique_artifact_path_tenant UNIQUE (cache_key, cache_level, tenant_id)`,

		// Add tenant_id to scan_queue
		`ALTER TABLE scan_queue 
		ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE`,

		// Update existing scan_queue records
		`UPDATE scan_queue sq
		SET tenant_id = ca.tenant_id
		FROM cached_artifacts ca
		WHERE sq.cached_artifact_id = ca.id AND sq.tenant_id IS NULL`,

		// Create index for tenant filtering on scan_queue
		`CREATE INDEX IF NOT EXISTS idx_scan_queue_tenant ON scan_queue(tenant_id)`,

		// Add tenant_id to scan_history
		`ALTER TABLE scan_history 
		ADD COLUMN IF NOT EXISTS tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE`,

		// Update existing scan_history records
		`UPDATE scan_history sh
		SET tenant_id = ca.tenant_id
		FROM cached_artifacts ca
		WHERE sh.cached_artifact_id = ca.id AND sh.tenant_id IS NULL`,

		// Create index for tenant filtering on scan_history
		`CREATE INDEX IF NOT EXISTS idx_scan_history_tenant ON scan_history(tenant_id)`,

		// Update the track_cache_access function to accept tenant_id
		`CREATE OR REPLACE FUNCTION track_cache_access(
			p_tenant_id UUID,
			p_artifact_path TEXT,
			p_cache_level VARCHAR(10),
			p_hit BOOLEAN,
			p_response_time_ms INTEGER,
			p_cache_source VARCHAR(10),
			p_client_ip INET,
			p_user_agent TEXT,
			p_user_id UUID
		)
		RETURNS UUID AS $$
		DECLARE
			v_cached_artifact_id UUID;
		BEGIN
			-- Find or create cached artifact record
			INSERT INTO cached_artifacts (tenant_id, artifact_path, artifact_type, cache_level, size_bytes, last_accessed, cache_key)
			VALUES (
				p_tenant_id,
				p_artifact_path, 
				split_part(p_artifact_path, '/', 1),
				p_cache_level,
				0,
				NOW(),
				p_artifact_path || ':' || p_cache_level
			)
			ON CONFLICT (cache_key, cache_level, tenant_id) 
			DO UPDATE SET 
				last_accessed = NOW(),
				hit_count = cached_artifacts.hit_count + CASE WHEN p_hit THEN 1 ELSE 0 END,
				miss_count = cached_artifacts.miss_count + CASE WHEN p_hit THEN 0 ELSE 1 END
			RETURNING id INTO v_cached_artifact_id;
			
			-- Log the access
			INSERT INTO cache_access_logs (
				tenant_id,
				cached_artifact_id,
				accessed_at,
				hit,
				response_time_ms,
				cache_source,
				client_ip,
				user_agent,
				user_id,
				access_type,
				status_code
			) VALUES (
				p_tenant_id,
				v_cached_artifact_id,
				NOW(),
				p_hit,
				p_response_time_ms,
				p_cache_source,
				p_client_ip,
				p_user_agent,
				p_user_id,
				'read',
				200
			);
			
			RETURN v_cached_artifact_id;
		END;
		$$ LANGUAGE plpgsql`,

		// Update queue_cache_scan function to accept tenant_id
		`CREATE OR REPLACE FUNCTION queue_cache_scan(
			p_tenant_id UUID,
			p_cached_artifact_id UUID,
			p_priority INTEGER DEFAULT 50,
			p_scan_type VARCHAR(50) DEFAULT 'full'
		)
		RETURNS UUID AS $$
		DECLARE
			v_scan_id UUID;
			v_artifact_path TEXT;
			v_artifact_type VARCHAR(50);
			v_tenant_id UUID;
		BEGIN
			-- Get artifact info including tenant_id
			SELECT artifact_path, artifact_type, tenant_id
			INTO v_artifact_path, v_artifact_type, v_tenant_id
			FROM cached_artifacts 
			WHERE id = p_cached_artifact_id;
			
			-- Create scan job
			INSERT INTO scan_queue (
				tenant_id,
				cached_artifact_id,
				artifact_path,
				artifact_type,
				priority,
				status,
				scan_type
			) VALUES (
				COALESCE(p_tenant_id, v_tenant_id),
				p_cached_artifact_id,
				v_artifact_path,
				v_artifact_type,
				p_priority,
				'queued',
				p_scan_type
			)
			RETURNING id INTO v_scan_id;
			
			-- Update artifact scan status
			UPDATE cached_artifacts
			SET 
				scan_status = 'queued',
				updated_at = NOW()
			WHERE id = p_cached_artifact_id;
			
			RETURN v_scan_id;
		END;
		$$ LANGUAGE plpgsql`,

		// Migration 022: Encryption support - tenant master keys, encryption metadata, audit logging
		`CREATE TABLE IF NOT EXISTS tenant_master_keys (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL UNIQUE,
			encrypted_key BYTEA NOT NULL,
			kms_key_id VARCHAR(255) NOT NULL,
			key_version INTEGER NOT NULL DEFAULT 1,
			is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			rotated_at TIMESTAMP,
			created_by UUID NOT NULL,
			last_accessed_at TIMESTAMP,
			access_count BIGINT DEFAULT 0,
			
			CONSTRAINT fk_tmk_tenant FOREIGN KEY (tenant_id) 
				REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT fk_tmk_creator FOREIGN KEY (created_by) 
				REFERENCES users(user_id) ON DELETE SET NULL
		)`,

		`CREATE INDEX IF NOT EXISTS idx_tmk_tenant_active ON tenant_master_keys(tenant_id) 
			WHERE is_active = true`,
		`CREATE INDEX IF NOT EXISTS idx_tmk_created_at ON tenant_master_keys(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_tmk_rotation ON tenant_master_keys(rotated_at) 
			WHERE is_active = true AND rotated_at IS NOT NULL`,

		`COMMENT ON TABLE tenant_master_keys IS 'Stores encrypted tenant master keys for envelope encryption'`,
		`COMMENT ON COLUMN tenant_master_keys.encrypted_key IS 'TMK encrypted by KMS root key'`,
		`COMMENT ON COLUMN tenant_master_keys.kms_key_id IS 'KMS key ID or ARN used to encrypt TMK'`,

		// Migration 022: Make created_by nullable for system-created TMKs
		`ALTER TABLE tenant_master_keys ALTER COLUMN created_by DROP NOT NULL`,
		`COMMENT ON COLUMN tenant_master_keys.created_by IS 'User who created the key. NULL for system-created keys (e.g., auto-created during first artifact upload).'`,

		// Add encryption columns to artifacts table
		`ALTER TABLE artifacts 
			ADD COLUMN IF NOT EXISTS encrypted BOOLEAN DEFAULT false,
			ADD COLUMN IF NOT EXISTS encryption_version INTEGER DEFAULT 1,
			ADD COLUMN IF NOT EXISTS encrypted_dek BYTEA,
			ADD COLUMN IF NOT EXISTS encryption_algorithm VARCHAR(50) DEFAULT 'AES-256-GCM',
			ADD COLUMN IF NOT EXISTS encryption_metadata JSONB`,

		`CREATE INDEX IF NOT EXISTS idx_artifacts_encrypted ON artifacts(encrypted) WHERE encrypted = true`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_enc_version ON artifacts(encryption_version)`,

		`COMMENT ON COLUMN artifacts.encrypted IS 'Whether artifact content is encrypted'`,
		`COMMENT ON COLUMN artifacts.encrypted_dek IS 'Data encryption key encrypted by KEK'`,
		`COMMENT ON COLUMN artifacts.encryption_metadata IS 'Nonce, auth tag, and other encryption params'`,

		// Create key_audit_log for compliance and security monitoring
		`CREATE TABLE IF NOT EXISTS key_audit_log (
			id BIGSERIAL PRIMARY KEY,
			event_id UUID NOT NULL DEFAULT gen_random_uuid(),
			timestamp TIMESTAMP NOT NULL DEFAULT NOW(),
			tenant_id UUID NOT NULL,
			user_id UUID,
			key_type VARCHAR(50) NOT NULL,
			key_id VARCHAR(255),
			operation VARCHAR(50) NOT NULL,
			artifact_id UUID,
			repository_id UUID,
			source_ip INET,
			user_agent TEXT,
			success BOOLEAN NOT NULL,
			error_message TEXT,
			duration_ms INTEGER,
			audit_chain_hash BYTEA,
			metadata JSONB,
			
			CONSTRAINT fk_audit_tenant FOREIGN KEY (tenant_id) 
				REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT fk_audit_user FOREIGN KEY (user_id) 
				REFERENCES users(user_id) ON DELETE SET NULL
		)`,

		`CREATE INDEX IF NOT EXISTS idx_key_audit_tenant_time ON key_audit_log(tenant_id, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_key_audit_user_time ON key_audit_log(user_id, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_key_audit_operation ON key_audit_log(operation, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_key_audit_artifact ON key_audit_log(artifact_id) 
			WHERE artifact_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_key_audit_success ON key_audit_log(success, timestamp DESC) 
			WHERE success = false`,

		`COMMENT ON TABLE key_audit_log IS 'Immutable audit log for all encryption key operations'`,
		`COMMENT ON COLUMN key_audit_log.audit_chain_hash IS 'SHA-256 hash linking to previous event for tamper detection'`,

		// Create function to update last_accessed_at for TMKs
		`CREATE OR REPLACE FUNCTION update_tmk_access()
		RETURNS TRIGGER AS $$
		BEGIN
			UPDATE tenant_master_keys 
			SET 
				last_accessed_at = NOW(),
				access_count = access_count + 1
			WHERE tenant_id = NEW.tenant_id 
			  AND NEW.key_type = 'TMK' 
			  AND is_active = true;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		// Trigger to track TMK access
		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_tmk_access ON key_audit_log;
			CREATE TRIGGER trigger_tmk_access
				AFTER INSERT ON key_audit_log
				FOR EACH ROW
				WHEN (NEW.key_type = 'TMK' AND NEW.operation IN ('access', 'decrypt'))
				EXECUTE FUNCTION update_tmk_access();
		END $$`,

		// Create encryption_settings table for tenant-specific encryption config
		`CREATE TABLE IF NOT EXISTS encryption_settings (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL UNIQUE,
			encryption_enabled BOOLEAN DEFAULT true,
			enforce_encryption BOOLEAN DEFAULT false,
			allowed_algorithms TEXT[] DEFAULT ARRAY['AES-256-GCM'],
			key_rotation_days INTEGER DEFAULT 90,
			auto_rotate BOOLEAN DEFAULT true,
			kms_provider VARCHAR(50) DEFAULT 'mock',
			kms_config JSONB,
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_by UUID,
			
			CONSTRAINT fk_enc_settings_tenant FOREIGN KEY (tenant_id) 
				REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT fk_enc_settings_updater FOREIGN KEY (updated_by) 
				REFERENCES users(user_id) ON DELETE SET NULL,
			CONSTRAINT check_rotation_days CHECK (key_rotation_days >= 30 AND key_rotation_days <= 365)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_enc_settings_tenant ON encryption_settings(tenant_id)`,

		`COMMENT ON TABLE encryption_settings IS 'Tenant-specific encryption configuration and policies'`,
		`COMMENT ON COLUMN encryption_settings.enforce_encryption IS 'Reject unencrypted artifact uploads if true'`,

		// Create view for encryption status dashboard
		`CREATE OR REPLACE VIEW encryption_status_view AS
		SELECT 
			t.tenant_id,
			t.name as tenant_name,
			es.encryption_enabled,
			es.enforce_encryption,
			es.key_rotation_days,
			tmk.key_version as current_tmk_version,
			tmk.rotated_at as last_rotation,
			EXTRACT(DAY FROM NOW() - COALESCE(tmk.rotated_at, tmk.created_at)) as days_since_rotation,
			tmk.access_count as tmk_access_count,
			COUNT(DISTINCT a.artifact_id) FILTER (WHERE a.encrypted = true) as encrypted_artifacts,
			COUNT(DISTINCT a.artifact_id) FILTER (WHERE a.encrypted = false) as unencrypted_artifacts,
			COUNT(DISTINCT kal.id) FILTER (WHERE kal.success = false AND kal.timestamp > NOW() - INTERVAL '24 hours') as failed_ops_24h
		FROM tenants t
		LEFT JOIN encryption_settings es ON es.tenant_id = t.tenant_id
		LEFT JOIN tenant_master_keys tmk ON tmk.tenant_id = t.tenant_id AND tmk.is_active = true
		LEFT JOIN artifacts a ON a.tenant_id = t.tenant_id
		LEFT JOIN key_audit_log kal ON kal.tenant_id = t.tenant_id
		GROUP BY t.tenant_id, t.name, es.encryption_enabled, es.enforce_encryption, 
				 es.key_rotation_days, tmk.key_version, tmk.rotated_at, 
				 tmk.created_at, tmk.access_count`,

		`COMMENT ON VIEW encryption_status_view IS 'Dashboard view for encryption status per tenant'`,

		// Insert default encryption settings for existing tenants
		`INSERT INTO encryption_settings (tenant_id, encryption_enabled, enforce_encryption, kms_provider)
		SELECT tenant_id, false, false, 'mock'
		FROM tenants
		WHERE tenant_id NOT IN (SELECT tenant_id FROM encryption_settings)`,

		// =====================================================
		// Migration 023: Artifact signing and integrity verification
		// =====================================================

		// Extend artifacts table with integrity hashes
		`ALTER TABLE artifacts
		ADD COLUMN IF NOT EXISTS sha256_hash VARCHAR(64),
		ADD COLUMN IF NOT EXISTS sha512_hash VARCHAR(128),
		ADD COLUMN IF NOT EXISTS hash_algorithm VARCHAR(20) DEFAULT 'sha256',
		ADD COLUMN IF NOT EXISTS signature_required BOOLEAN DEFAULT false,
		ADD COLUMN IF NOT EXISTS signature_verified BOOLEAN DEFAULT false,
		ADD COLUMN IF NOT EXISTS signature_verified_at TIMESTAMP`,

		`CREATE INDEX IF NOT EXISTS idx_artifacts_sha256_hash ON artifacts(sha256_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_sha512_hash ON artifacts(sha512_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_signature_verified ON artifacts(signature_verified)`,

		// Add signature policy to repositories
		`ALTER TABLE repositories
		ADD COLUMN IF NOT EXISTS signature_policy VARCHAR(20) DEFAULT 'optional' CHECK (signature_policy IN ('disabled', 'optional', 'required', 'strict')),
		ADD COLUMN IF NOT EXISTS allowed_signers TEXT[],
		ADD COLUMN IF NOT EXISTS signature_verification_enabled BOOLEAN DEFAULT false,
		ADD COLUMN IF NOT EXISTS cosign_enabled BOOLEAN DEFAULT false,
		ADD COLUMN IF NOT EXISTS pgp_enabled BOOLEAN DEFAULT false,
		ADD COLUMN IF NOT EXISTS sigstore_enabled BOOLEAN DEFAULT false`,

		`ALTER TABLE repositories
		ADD COLUMN IF NOT EXISTS pq_signature_enabled BOOLEAN DEFAULT false`,

		`CREATE INDEX IF NOT EXISTS idx_repositories_signature_policy ON repositories(signature_policy)`,

		// Create artifact_signatures table
		`CREATE TABLE IF NOT EXISTS artifact_signatures (
			signature_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
			signature_type VARCHAR(20) NOT NULL CHECK (signature_type IN ('cosign', 'pgp', 'sigstore', 'x509', 'ssh', 'hybrid-pq')),
			signature_format VARCHAR(20) NOT NULL CHECK (signature_format IN ('binary', 'ascii-armor', 'json', 'pem', 'der')),
			signature_data BYTEA NOT NULL,
			signature_algorithm VARCHAR(50),
			signer_identity VARCHAR(500),
			signer_fingerprint VARCHAR(128),
			public_key TEXT,
			public_key_url TEXT,
			verified BOOLEAN DEFAULT false,
			verification_method VARCHAR(50),
			verification_status VARCHAR(20) DEFAULT 'pending' CHECK (verification_status IN ('pending', 'valid', 'invalid', 'expired', 'revoked', 'untrusted')),
			verification_error TEXT,
			verified_at TIMESTAMP,
			verified_by UUID REFERENCES users(user_id),
			cosign_bundle JSONB,
			cosign_certificate TEXT,
			cosign_signature_digest VARCHAR(64),
			rekor_log_index BIGINT,
			rekor_uuid VARCHAR(100),
			pgp_key_id VARCHAR(40),
			pgp_key_fingerprint VARCHAR(40),
			pgp_signature_version INTEGER,
			sigstore_bundle JSONB,
			sigstore_predicate_type VARCHAR(200),
			attestation_payload JSONB,
			signature_storage_path TEXT,
			certificate_storage_path TEXT,
			signed_at TIMESTAMP,
			uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for artifact_signatures
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_tenant_id ON artifact_signatures(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_artifact_id ON artifact_signatures(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_repository_id ON artifact_signatures(repository_id)`,
		// Allow hybrid post-quantum signatures on tables created before they existed
		`ALTER TABLE artifact_signatures DROP CONSTRAINT IF EXISTS artifact_signatures_signature_type_check`,
		`ALTER TABLE artifact_signatures ADD CONSTRAINT artifact_signatures_signature_type_check
		CHECK (signature_type IN ('cosign', 'pgp', 'sigstore', 'x509', 'ssh', 'hybrid-pq'))`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_type ON artifact_signatures(signature_type)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_verified ON artifact_signatures(verified)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_verification_status ON artifact_signatures(verification_status)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_signer_identity ON artifact_signatures(signer_identity)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_signer_fingerprint ON artifact_signatures(signer_fingerprint)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_expires_at ON artifact_signatures(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_lookup ON artifact_signatures(tenant_id, artifact_id, signature_type)`,

		// Create public_keys table
		`CREATE TABLE IF NOT EXISTS public_keys (
			key_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			repository_id UUID REFERENCES repositories(repository_id) ON DELETE CASCADE,
			key_name VARCHAR(255) NOT NULL,
			key_type VARCHAR(20) NOT NULL CHECK (key_type IN ('pgp', 'x509', 'cosign', 'ssh', 'jwk')),
			key_format VARCHAR(20) NOT NULL CHECK (key_format IN ('pem', 'der', 'ascii-armor', 'jwk', 'openssh')),
			public_key TEXT NOT NULL,
			key_fingerprint VARCHAR(128) NOT NULL,
			key_id_short VARCHAR(40),
			key_algorithm VARCHAR(50),
			key_size INTEGER,
			owner_email VARCHAR(255),
			owner_name VARCHAR(255),
			organization VARCHAR(255),
			trusted BOOLEAN DEFAULT false,
			enabled BOOLEAN DEFAULT true,
			revoked BOOLEAN DEFAULT false,
			revoked_at TIMESTAMP,
			revocation_reason TEXT,
			valid_from TIMESTAMP,
			valid_until TIMESTAMP,
			description TEXT,
			key_source VARCHAR(100),
			key_source_url TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_by UUID REFERENCES users(user_id),
			UNIQUE(tenant_id, key_fingerprint)
		)`,

		// Indexes for public_keys
		`CREATE INDEX IF NOT EXISTS idx_public_keys_tenant_id ON public_keys(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_public_keys_repository_id ON public_keys(repository_id)`,
		`CREATE INDEX IF NOT EXISTS idx_public_keys_fingerprint ON public_keys(key_fingerprint)`,
		`CREATE INDEX IF NOT EXISTS idx_public_keys_trusted ON public_keys(trusted)`,
		`CREATE INDEX IF NOT EXISTS idx_public_keys_enabled ON public_keys(enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_public_keys_owner_email ON public_keys(owner_email)`,

		// Create signature_verification_logs table
		`CREATE TABLE IF NOT EXISTS signature_verification_logs (
			log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			signature_id UUID REFERENCES artifact_signatures(signature_id) ON DELETE CASCADE,
			verification_type VARCHAR(50) NOT NULL,
			verification_result VARCHAR(20) NOT NULL CHECK (verification_result IN ('success', 'failure', 'error')),
			verification_status VARCHAR(20) NOT NULL,
			verification_method VARCHAR(50),
			error_message TEXT,
			error_code VARCHAR(50),
			verified_by UUID REFERENCES users(user_id),
			client_ip VARCHAR(45),
			user_agent VARCHAR(500),
			verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for signature_verification_logs
		`CREATE INDEX IF NOT EXISTS idx_sig_verification_logs_tenant_id ON signature_verification_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sig_verification_logs_artifact_id ON signature_verification_logs(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sig_verification_logs_signature_id ON signature_verification_logs(signature_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sig_verification_logs_result ON signature_verification_logs(verification_result)`,
		`CREATE INDEX IF NOT EXISTS idx_sig_verification_logs_verified_at ON signature_verification_logs(verified_at)`,

		// Create views for signature status
		`CREATE OR REPLACE VIEW artifacts_with_signatures AS
		SELECT 
			a.artifact_id,
			a.tenant_id,
			a.name,
			a.version,
			a.type,
			a.repository_id,
			a.sha256_hash,
			a.sha512_hash,
			a.signature_required,
			a.signature_verified,
			a.signature_verified_at,
			COUNT(DISTINCT asig.signature_id) AS signature_count,
			COUNT(DISTINCT CASE WHEN asig.verified = true THEN asig.signature_id END) AS verified_signature_count,
			COUNT(DISTINCT CASE WHEN asig.verification_status = 'valid' THEN asig.signature_id END) AS valid_signature_count,
			MAX(asig.verified_at) AS last_verification_at,
			BOOL_OR(asig.verified) AS has_verified_signature,
			ARRAY_AGG(DISTINCT asig.signature_type) FILTER (WHERE asig.signature_type IS NOT NULL) AS signature_types
		FROM artifacts a
		LEFT JOIN artifact_signatures asig ON a.artifact_id = asig.artifact_id
		GROUP BY a.artifact_id, a.tenant_id, a.name, a.version, a.type, a.repository_id, 
				 a.sha256_hash, a.sha512_hash, a.signature_required, 
				 a.signature_verified, a.signature_verified_at`,

		`CREATE OR REPLACE VIEW repository_signature_policies AS
		SELECT 
			r.repository_id,
			r.tenant_id,
			r.name AS repository_name,
			r.type AS repository_type,
			r.signature_policy,
			r.signature_verification_enabled,
			r.cosign_enabled,
			r.pgp_enabled,
			r.sigstore_enabled,
			r.allowed_signers,
			COUNT(DISTINCT a.artifact_id) AS artifact_count,
			COUNT(DISTINCT CASE WHEN a.signature_verified = true THEN a.artifact_id END) AS verified_artifact_count,
			COUNT(DISTINCT asig.signature_id) AS total_signatures
		FROM repositories r
		LEFT JOIN artifacts a ON r.repository_id = a.repository_id
		LEFT JOIN artifact_signatures asig ON a.artifact_id = asig.artifact_id
		GROUP BY r.repository_id, r.tenant_id, r.name, r.type, r.signature_policy,
				 r.signature_verification_enabled, r.cosign_enabled, r.pgp_enabled,
				 r.sigstore_enabled, r.allowed_signers`,

		// Triggers for signature management
		`CREATE OR REPLACE FUNCTION update_artifact_signature_status()
		RETURNS TRIGGER AS $$
		BEGIN
			UPDATE artifacts
			SET 
				signature_verified = EXISTS (
					SELECT 1 FROM artifact_signatures
					WHERE artifact_id = NEW.artifact_id
					AND verified = true
					AND verification_status = 'valid'
				),
				signature_verified_at = CASE
					WHEN NEW.verified = true AND NEW.verification_status = 'valid' THEN NEW.verified_at
					ELSE signature_verified_at
				END,
				updated_at = CURRENT_TIMESTAMP
			WHERE artifact_id = NEW.artifact_id;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_artifact_signature_status ON artifact_signatures;
			CREATE TRIGGER trigger_update_artifact_signature_status
				AFTER INSERT OR UPDATE OF verified, verification_status ON artifact_signatures
				FOR EACH ROW
				EXECUTE FUNCTION update_artifact_signature_status();
		END $$`,

		`CREATE OR REPLACE FUNCTION update_signature_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_artifact_signatures_updated_at ON artifact_signatures;
			CREATE TRIGGER trigger_artifact_signatures_updated_at
				BEFORE UPDATE ON artifact_signatures
				FOR EACH ROW
				EXECUTE FUNCTION update_signature_timestamp();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_public_keys_updated_at ON public_keys;
			CREATE TRIGGER trigger_public_keys_updated_at
				BEFORE UPDATE ON public_keys
				FOR EACH ROW
				EXECUTE FUNCTION update_signature_timestamp();
		END $$`,

		// ============================================
		// Migration 024: Artifact Properties System
		// ============================================

		`CREATE TABLE IF NOT EXISTS artifact_properties (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			repository_id VARCHAR(255) NOT NULL,
			artifact_id VARCHAR(255) NOT NULL,
			key VARCHAR(255) NOT NULL,
			value TEXT NOT NULL,
			value_type VARCHAR(50) DEFAULT 'string',
			is_sensitive BOOLEAN DEFAULT FALSE,
			is_system BOOLEAN DEFAULT FALSE,
			is_multi_value BOOLEAN DEFAULT FALSE,
			encrypted_value TEXT,
			encryption_key_id VARCHAR(255),
			encryption_algorithm VARCHAR(50),
			nonce VARCHAR(255),
			created_by UUID REFERENCES users(user_id),
			created_at TIMESTAMP DEFAULT NOW(),
			updated_by UUID REFERENCES users(user_id),
			updated_at TIMESTAMP DEFAULT NOW(),
			version INTEGER DEFAULT 1,
			tags TEXT[],
			description TEXT,
			CONSTRAINT artifact_properties_key_format CHECK (key ~ '^[a-zA-Z0-9._-]+$'),
			CONSTRAINT artifact_properties_value_size CHECK (length(value) <= 65535)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_lookup 
		 ON artifact_properties(tenant_id, repository_id, artifact_id)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_key 
		 ON artifact_properties(tenant_id, key)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_key_value 
		 ON artifact_properties(tenant_id, key, value)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_artifact 
		 ON artifact_properties(tenant_id, artifact_id)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_system 
		 ON artifact_properties(tenant_id, is_system)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_search 
		 ON artifact_properties USING GIN(to_tsvector('english', key || ' ' || value))`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_created 
		 ON artifact_properties(tenant_id, created_at DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_artifact_properties_updated 
		 ON artifact_properties(tenant_id, updated_at DESC)`,

		`CREATE MATERIALIZED VIEW IF NOT EXISTS property_search_index AS
		 SELECT 
			ap.id,
			ap.tenant_id,
			ap.repository_id,
			ap.artifact_id,
			ap.key,
			ap.value,
			ap.value_type,
			ap.is_sensitive,
			ap.is_system,
			ap.created_at,
			ap.updated_at,
			to_tsvector('english', ap.key || ' ' || ap.value) as search_vector
		 FROM artifact_properties ap
		 WHERE ap.is_sensitive = FALSE`,

		`CREATE INDEX IF NOT EXISTS idx_property_search_vector 
		 ON property_search_index USING GIN(search_vector)`,

		`CREATE INDEX IF NOT EXISTS idx_property_search_tenant 
		 ON property_search_index(tenant_id)`,

		`CREATE TABLE IF NOT EXISTS property_audit_log (
			id BIGSERIAL PRIMARY KEY,
			tenant_id UUID NOT NULL,
			property_id UUID,
			artifact_id VARCHAR(255) NOT NULL,
			action VARCHAR(50) NOT NULL,
			key VARCHAR(255) NOT NULL,
			old_value TEXT,
			new_value TEXT,
			user_id UUID,
			username VARCHAR(255),
			ip_address INET,
			user_agent TEXT,
			timestamp TIMESTAMP DEFAULT NOW(),
			correlation_id UUID,
			metadata JSONB
		)`,

		`CREATE INDEX IF NOT EXISTS idx_property_audit_tenant 
		 ON property_audit_log(tenant_id, timestamp DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_property_audit_artifact 
		 ON property_audit_log(artifact_id, timestamp DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_property_audit_user 
		 ON property_audit_log(user_id, timestamp DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_property_audit_action 
		 ON property_audit_log(tenant_id, action, timestamp DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_property_audit_correlation 
		 ON property_audit_log(correlation_id)`,

		`CREATE TABLE IF NOT EXISTS property_templates (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			category VARCHAR(100),
			properties JSONB NOT NULL,
			is_system BOOLEAN DEFAULT FALSE,
			is_active BOOLEAN DEFAULT TRUE,
			created_by UUID REFERENCES users(user_id),
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(tenant_id, name)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_property_templates_tenant 
		 ON property_templates(tenant_id, is_active)`,

		`CREATE INDEX IF NOT EXISTS idx_property_templates_category 
		 ON property_templates(tenant_id, category)`,

		// Note: Property permissions need to be added per-tenant through the application
		// or manually as they require a tenant_id

		`CREATE OR REPLACE FUNCTION refresh_property_search_index()
		 RETURNS void AS $$
		 BEGIN
			REFRESH MATERIALIZED VIEW CONCURRENTLY property_search_index;
		 END;
		 $$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION log_property_change()
		 RETURNS TRIGGER AS $$
		 BEGIN
			IF TG_OP = 'INSERT' THEN
				INSERT INTO property_audit_log (
					tenant_id, property_id, artifact_id, action, key, new_value, user_id
				) VALUES (
					NEW.tenant_id, NEW.id, NEW.artifact_id, 'CREATE', NEW.key, 
					CASE WHEN NEW.is_sensitive THEN '***REDACTED***' ELSE NEW.value END,
					NEW.created_by
				);
			ELSIF TG_OP = 'UPDATE' THEN
				INSERT INTO property_audit_log (
					tenant_id, property_id, artifact_id, action, key, old_value, new_value, user_id
				) VALUES (
					NEW.tenant_id, NEW.id, NEW.artifact_id, 'UPDATE', NEW.key,
					CASE WHEN OLD.is_sensitive THEN '***REDACTED***' ELSE OLD.value END,
					CASE WHEN NEW.is_sensitive THEN '***REDACTED***' ELSE NEW.value END,
					NEW.updated_by
				);
			ELSIF TG_OP = 'DELETE' THEN
				INSERT INTO property_audit_log (
					tenant_id, property_id, artifact_id, action, key, old_value
				) VALUES (
					OLD.tenant_id, OLD.id, OLD.artifact_id, 'DELETE', OLD.key,
					CASE WHEN OLD.is_sensitive THEN '***REDACTED***' ELSE OLD.value END
				);
			END IF;
			RETURN NEW;
		 END;
		 $$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_log_property_change ON artifact_properties;
			CREATE TRIGGER trigger_log_property_change
			 AFTER INSERT OR UPDATE OR DELETE ON artifact_properties
			 FOR EACH ROW EXECUTE FUNCTION log_property_change();
		END $$`,

		`CREATE OR REPLACE VIEW v_artifact_properties_public AS
		 SELECT 
			ap.id,
			ap.tenant_id,
			ap.repository_id,
			ap.artifact_id,
			ap.key,
			ap.value,
			ap.value_type,
			ap.is_system,
			ap.is_multi_value,
			ap.created_by,
			ap.created_at,
			ap.updated_by,
			ap.updated_at,
			ap.description,
			ap.tags
		 FROM artifact_properties ap
		 WHERE ap.is_sensitive = FALSE`,

		`CREATE OR REPLACE VIEW v_property_statistics AS
		 SELECT 
			tenant_id,
			COUNT(*) as total_properties,
			COUNT(DISTINCT artifact_id) as artifacts_with_properties,
			COUNT(DISTINCT key) as unique_keys,
			COUNT(*) FILTER (WHERE is_sensitive = TRUE) as sensitive_properties,
			COUNT(*) FILTER (WHERE is_system = TRUE) as system_properties,
			COUNT(*) FILTER (WHERE is_multi_value = TRUE) as multi_value_properties,
			MAX(created_at) as last_property_added
		 FROM artifact_properties
		 GROUP BY tenant_id`,

		// Migration 017: S3/MinIO Replication Node Support
		`ALTER TABLE replication_nodes 
			ADD COLUMN IF NOT EXISTS node_type VARCHAR(20) DEFAULT 'local' CHECK (node_type IN ('local', 's3', 'minio', 'gcs', 'azure')),
			ADD COLUMN IF NOT EXISTS s3_endpoint VARCHAR(500),
			ADD COLUMN IF NOT EXISTS s3_region VARCHAR(100),
			ADD COLUMN IF NOT EXISTS s3_bucket VARCHAR(255),
			ADD COLUMN IF NOT EXISTS s3_access_key TEXT,
			ADD COLUMN IF NOT EXISTS s3_secret_key TEXT,
			ADD COLUMN IF NOT EXISTS s3_use_ssl BOOLEAN DEFAULT true,
			ADD COLUMN IF NOT EXISTS s3_path_prefix VARCHAR(500)`,

		`CREATE INDEX IF NOT EXISTS idx_replication_nodes_type 
			ON replication_nodes(tenant_id, node_type, is_active)`,

		`UPDATE replication_nodes SET node_type = 'local' WHERE node_type IS NULL`,

		`COMMENT ON COLUMN replication_nodes.node_type IS 'Type of storage node: local (filesystem), s3 (AWS S3), minio (MinIO), gcs (Google Cloud Storage), azure (Azure Blob)'`,

		`COMMENT ON COLUMN replication_nodes.s3_endpoint IS 'S3-compatible endpoint URL (e.g., http://127.0.0.1:9000 for MinIO)'`,

		`COMMENT ON COLUMN replication_nodes.s3_bucket IS 'S3 bucket name for remote storage'`,

		`COMMENT ON COLUMN replication_nodes.s3_path_prefix IS 'Optional path prefix within the bucket'`,

		// ============================================
		// AI MODEL REPOSITORY SUPPORT
		// ============================================

		// AI Model Metadata Table - Comprehensive metadata for AI/ML models
		`CREATE TABLE IF NOT EXISTS ai_model_metadata (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			
			-- Model Identity
			model_name VARCHAR(255) NOT NULL,
			model_version VARCHAR(100) NOT NULL,
			model_type VARCHAR(50) NOT NULL,
			
			-- Framework Information
			framework VARCHAR(100) NOT NULL,
			framework_version VARCHAR(50),
			python_version VARCHAR(50),
			cuda_version VARCHAR(50),
			cudnn_version VARCHAR(50),
			
			-- Model Architecture
			architecture_name VARCHAR(255),
			architecture_config JSONB,
			total_parameters BIGINT,
			trainable_parameters BIGINT,
			model_size_bytes BIGINT NOT NULL,
			model_size_mb DECIMAL(10,2),
			
			-- Input/Output Specifications
			input_shape JSONB,
			output_shape JSONB,
			input_preprocessing JSONB,
			output_postprocessing JSONB,
			
			-- Training Information
			training_dataset VARCHAR(255),
			training_dataset_size INTEGER,
			training_epochs INTEGER,
			training_duration_hours DECIMAL(10,2),
			training_framework_config JSONB,
			loss_function VARCHAR(100),
			optimizer VARCHAR(100),
			learning_rate DECIMAL(10,8),
			batch_size INTEGER,
			
			-- Performance Metrics
			accuracy DECIMAL(5,4),
			precision_score DECIMAL(5,4),
			recall DECIMAL(5,4),
			f1_score DECIMAL(5,4),
			top5_accuracy DECIMAL(5,4),
			inference_time_ms DECIMAL(10,2),
			throughput_samples_per_sec INTEGER,
			custom_metrics JSONB,
			
			-- Model Lineage and Versioning
			parent_model_id UUID REFERENCES ai_model_metadata(id),
			is_fine_tuned BOOLEAN DEFAULT FALSE,
			fine_tuning_description TEXT,
			checkpoint_path VARCHAR(500),
			version_notes TEXT,
			semantic_version VARCHAR(50),
			
			-- Deployment Information
			deployment_status VARCHAR(50) DEFAULT 'development',
			deployment_platform VARCHAR(100),
			serving_framework VARCHAR(100),
			hardware_requirements JSONB,
			runtime_environment JSONB,
			endpoint_url VARCHAR(500),
			api_version VARCHAR(50),
			
			-- License and Compliance
			model_license VARCHAR(100),
			license_restrictions JSONB,
			data_license VARCHAR(100),
			ethical_considerations TEXT,
			intended_use TEXT,
			out_of_scope_use TEXT,
			
			-- Security and Privacy
			contains_pii BOOLEAN DEFAULT FALSE,
			differential_privacy_applied BOOLEAN DEFAULT FALSE,
			privacy_epsilon DECIMAL(10,6),
			federated_learning BOOLEAN DEFAULT FALSE,
			model_encryption_enabled BOOLEAN DEFAULT FALSE,
			
			-- Tags and Classification
			tags TEXT[],
			use_case VARCHAR(255),
			domain VARCHAR(100),
			task_type VARCHAR(100),
			
			-- Metadata and Timestamps
			created_by VARCHAR(255),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			last_deployed_at TIMESTAMP WITH TIME ZONE,
			deprecated_at TIMESTAMP WITH TIME ZONE,
			
			-- Additional metadata
			additional_metadata JSONB,
			documentation_url VARCHAR(500),
			model_card_url VARCHAR(500),
			
			-- Constraints
			UNIQUE(tenant_id, model_name, model_version),
			CHECK (model_size_bytes > 0),
			CHECK (accuracy IS NULL OR (accuracy >= 0 AND accuracy <= 1)),
			CHECK (precision_score IS NULL OR (precision_score >= 0 AND precision_score <= 1)),
			CHECK (recall IS NULL OR (recall >= 0 AND recall <= 1)),
			CHECK (f1_score IS NULL OR (f1_score >= 0 AND f1_score <= 1))
		)`,

		// Model Version History Table
		`CREATE TABLE IF NOT EXISTS ai_model_version_history (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			model_name VARCHAR(255) NOT NULL,
			from_version VARCHAR(100),
			to_version VARCHAR(100) NOT NULL,
			version_type VARCHAR(50) NOT NULL,
			change_summary TEXT NOT NULL,
			performance_delta JSONB,
			breaking_changes BOOLEAN DEFAULT FALSE,
			migration_required BOOLEAN DEFAULT FALSE,
			migration_guide TEXT,
			changed_by VARCHAR(255),
			changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// Model Deployment History Table
		`CREATE TABLE IF NOT EXISTS ai_model_deployment_history (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			model_metadata_id UUID NOT NULL REFERENCES ai_model_metadata(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			deployment_id VARCHAR(255) NOT NULL,
			environment VARCHAR(100) NOT NULL,
			platform VARCHAR(100) NOT NULL,
			status VARCHAR(50) NOT NULL,
			deployed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			deployed_by VARCHAR(255),
			undeployed_at TIMESTAMP WITH TIME ZONE,
			undeployed_by VARCHAR(255),
			deployment_config JSONB,
			rollback_strategy VARCHAR(100),
			health_check_url VARCHAR(500),
			monitoring_dashboard_url VARCHAR(500),
			error_message TEXT,
			logs_url VARCHAR(500),
			UNIQUE(deployment_id, environment)
		)`,

		// Model Experiment Tracking Table
		`CREATE TABLE IF NOT EXISTS ai_model_experiments (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			model_metadata_id UUID REFERENCES ai_model_metadata(id) ON DELETE SET NULL,
			experiment_name VARCHAR(255) NOT NULL,
			experiment_id VARCHAR(255) UNIQUE NOT NULL,
			description TEXT,
			hyperparameters JSONB NOT NULL,
			metrics JSONB NOT NULL,
			artifacts JSONB,
			status VARCHAR(50) NOT NULL,
			start_time TIMESTAMP WITH TIME ZONE NOT NULL,
			end_time TIMESTAMP WITH TIME ZONE,
			duration_seconds INTEGER,
			git_commit_hash VARCHAR(40),
			git_branch VARCHAR(255),
			code_version VARCHAR(100),
			created_by VARCHAR(255),
			tags TEXT[],
			notes TEXT,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// Model Performance Monitoring Table
		`CREATE TABLE IF NOT EXISTS ai_model_performance_monitoring (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			model_metadata_id UUID NOT NULL REFERENCES ai_model_metadata(id) ON DELETE CASCADE,
			deployment_id UUID REFERENCES ai_model_deployment_history(id),
			timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
			latency_p50_ms DECIMAL(10,2),
			latency_p95_ms DECIMAL(10,2),
			latency_p99_ms DECIMAL(10,2),
			throughput_qps INTEGER,
			error_rate DECIMAL(5,4),
			accuracy DECIMAL(5,4),
			precision_score DECIMAL(5,4),
			recall DECIMAL(5,4),
			f1_score DECIMAL(5,4),
			cpu_utilization_percent DECIMAL(5,2),
			memory_utilization_mb INTEGER,
			gpu_utilization_percent DECIMAL(5,2),
			gpu_memory_mb INTEGER,
			input_distribution_drift DECIMAL(5,4),
			prediction_drift DECIMAL(5,4),
			data_quality_score DECIMAL(5,4),
			custom_metrics JSONB,
			CHECK (latency_p50_ms >= 0),
			CHECK (throughput_qps >= 0),
			CHECK (error_rate >= 0 AND error_rate <= 1)
		)`,

		// AI Model Metadata Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_tenant ON ai_model_metadata(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_artifact ON ai_model_metadata(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_name_version ON ai_model_metadata(model_name, model_version)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_type ON ai_model_metadata(model_type)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_framework ON ai_model_metadata(framework)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_deployment_status ON ai_model_metadata(deployment_status)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_created_at ON ai_model_metadata(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_tags ON ai_model_metadata USING GIN(tags)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_use_case ON ai_model_metadata(use_case)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_domain ON ai_model_metadata(domain)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_parent ON ai_model_metadata(parent_model_id)`,

		// Version History Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_version_history_tenant ON ai_model_version_history(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_version_history_name ON ai_model_version_history(model_name)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_version_history_changed_at ON ai_model_version_history(changed_at DESC)`,

		// Deployment History Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_deployment_model ON ai_model_deployment_history(model_metadata_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_deployment_tenant ON ai_model_deployment_history(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_deployment_environment ON ai_model_deployment_history(environment)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_deployment_status ON ai_model_deployment_history(status)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_deployment_deployed_at ON ai_model_deployment_history(deployed_at DESC)`,

		// Experiment Tracking Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_tenant ON ai_model_experiments(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_model ON ai_model_experiments(model_metadata_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_name ON ai_model_experiments(experiment_name)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_status ON ai_model_experiments(status)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_created_at ON ai_model_experiments(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_tags ON ai_model_experiments USING GIN(tags)`,

		// Performance Monitoring Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_performance_model ON ai_model_performance_monitoring(model_metadata_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_performance_deployment ON ai_model_performance_monitoring(deployment_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_performance_timestamp ON ai_model_performance_monitoring(timestamp DESC)`,

		// JSONB Indexes
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_architecture_config ON ai_model_metadata USING GIN(architecture_config)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_metadata_custom_metrics ON ai_model_metadata USING GIN(custom_metrics)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_hyperparameters ON ai_model_experiments USING GIN(hyperparameters)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_model_experiments_metrics ON ai_model_experiments USING GIN(metrics)`,

		// Views for Common Queries
		`CREATE OR REPLACE VIEW ai_model_latest_versions AS
		SELECT DISTINCT ON (tenant_id, model_name)
			id, tenant_id, artifact_id, model_name, model_version, model_type,
			framework, framework_version, model_size_mb, accuracy, f1_score,
			inference_time_ms, deployment_status, created_at, updated_at
		FROM ai_model_metadata
		ORDER BY tenant_id, model_name, created_at DESC`,

		`CREATE OR REPLACE VIEW ai_models_in_production AS
		SELECT m.*, d.deployment_id, d.environment, d.deployed_at, d.deployed_by
		FROM ai_model_metadata m
		JOIN ai_model_deployment_history d ON m.id = d.model_metadata_id
		WHERE d.status = 'active' AND d.environment = 'production' AND d.undeployed_at IS NULL`,

		`CREATE OR REPLACE VIEW ai_model_performance_summary AS
		SELECT model_metadata_id, COUNT(*) as total_records,
			AVG(latency_p50_ms) as avg_latency_p50,
			AVG(latency_p95_ms) as avg_latency_p95,
			AVG(throughput_qps) as avg_throughput,
			AVG(error_rate) as avg_error_rate,
			AVG(accuracy) as avg_accuracy,
			MAX(timestamp) as last_updated
		FROM ai_model_performance_monitoring
		WHERE timestamp > CURRENT_TIMESTAMP - INTERVAL '7 days'
		GROUP BY model_metadata_id`,

		// Functions for Model Management
		`CREATE OR REPLACE FUNCTION compare_model_versions(
			p_tenant_id UUID, p_model_name VARCHAR, p_version1 VARCHAR, p_version2 VARCHAR
		) RETURNS TABLE (
			metric_name VARCHAR, version1_value DECIMAL, version2_value DECIMAL,
			delta DECIMAL, delta_percent DECIMAL
		) AS $$
		BEGIN
			RETURN QUERY
			WITH v1 AS (
				SELECT accuracy, precision_score, recall, f1_score, inference_time_ms
				FROM ai_model_metadata
				WHERE tenant_id = p_tenant_id AND model_name = p_model_name AND model_version = p_version1
			),
			v2 AS (
				SELECT accuracy, precision_score, recall, f1_score, inference_time_ms
				FROM ai_model_metadata
				WHERE tenant_id = p_tenant_id AND model_name = p_model_name AND model_version = p_version2
			)
			SELECT 'accuracy'::VARCHAR, v1.accuracy::DECIMAL, v2.accuracy::DECIMAL,
				(v2.accuracy - v1.accuracy)::DECIMAL,
				(CASE WHEN v1.accuracy > 0 THEN ((v2.accuracy - v1.accuracy) / v1.accuracy * 100) ELSE NULL END)::DECIMAL
			FROM v1, v2
			UNION ALL
			SELECT 'f1_score'::VARCHAR, v1.f1_score::DECIMAL, v2.f1_score::DECIMAL,
				(v2.f1_score - v1.f1_score)::DECIMAL,
				(CASE WHEN v1.f1_score > 0 THEN ((v2.f1_score - v1.f1_score) / v1.f1_score * 100) ELSE NULL END)::DECIMAL
			FROM v1, v2
			UNION ALL
			SELECT 'inference_time_ms'::VARCHAR, v1.inference_time_ms::DECIMAL, v2.inference_time_ms::DECIMAL,
				(v2.inference_time_ms - v1.inference_time_ms)::DECIMAL,
				(CASE WHEN v1.inference_time_ms > 0 THEN ((v2.inference_time_ms - v1.inference_time_ms) / v1.inference_time_ms * 100) ELSE NULL END)::DECIMAL
			FROM v1, v2;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION auto_deprecate_old_versions()
		RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.environment = 'production' AND NEW.status = 'active' THEN
				UPDATE ai_model_metadata
				SET deployment_status = 'deprecated', deprecated_at = CURRENT_TIMESTAMP
				WHERE id IN (
					SELECT m.id FROM ai_model_metadata m
					WHERE m.model_name = (SELECT model_name FROM ai_model_metadata WHERE id = NEW.model_metadata_id)
					AND m.id != NEW.model_metadata_id AND m.deployment_status = 'production'
					AND m.tenant_id = NEW.tenant_id
				);
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_auto_deprecate_versions ON ai_model_deployment_history;
			CREATE TRIGGER trigger_auto_deprecate_versions
			AFTER INSERT ON ai_model_deployment_history
			FOR EACH ROW EXECUTE FUNCTION auto_deprecate_old_versions();
		END $$`,

		`CREATE OR REPLACE FUNCTION update_ai_model_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_ai_model_updated_at ON ai_model_metadata;
			CREATE TRIGGER trigger_update_ai_model_updated_at
			BEFORE UPDATE ON ai_model_metadata
			FOR EACH ROW EXECUTE FUNCTION update_ai_model_updated_at();
		END $$`,

		// Comments for Documentation
		`COMMENT ON TABLE ai_model_metadata IS 'Comprehensive metadata for AI/ML models including architecture, training, and deployment information'`,
		`COMMENT ON TABLE ai_model_version_history IS 'Tracks changes and evolution of model versions'`,
		`COMMENT ON TABLE ai_model_deployment_history IS 'Records all model deployment events across environments'`,
		`COMMENT ON TABLE ai_model_experiments IS 'Tracks ML experiments and hyperparameter tuning runs'`,
		`COMMENT ON TABLE ai_model_performance_monitoring IS 'Monitors model performance metrics in production'`,

		// ============================================
		// MIGRATION 018: DATASET REPOSITORY SUPPORT
		// ============================================
		// Dataset Metadata Table
		`CREATE TABLE IF NOT EXISTS dataset_metadata (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			dataset_name VARCHAR(255) NOT NULL,
			dataset_version VARCHAR(100) NOT NULL,
			dataset_type VARCHAR(50) NOT NULL,
			file_format VARCHAR(50) NOT NULL,
			compression VARCHAR(50),
			encoding VARCHAR(50),
			delimiter VARCHAR(10),
			schema_definition JSONB,
			column_count INTEGER,
			total_columns INTEGER,
			categorical_columns TEXT[],
			numerical_columns TEXT[],
			text_columns TEXT[],
			datetime_columns TEXT[],
			row_count BIGINT NOT NULL,
			total_rows BIGINT,
			total_size_bytes BIGINT NOT NULL,
			total_size_mb DECIMAL(12,2),
			file_count INTEGER DEFAULT 1,
			is_partitioned BOOLEAN DEFAULT FALSE,
			partition_columns TEXT[],
			completeness_score DECIMAL(5,4),
			uniqueness_score DECIMAL(5,4),
			validity_score DECIMAL(5,4),
			consistency_score DECIMAL(5,4),
			accuracy_score DECIMAL(5,4),
			overall_quality_score DECIMAL(5,4),
			missing_value_count BIGINT,
			missing_value_percentage DECIMAL(5,2),
			duplicate_row_count BIGINT,
			duplicate_percentage DECIMAL(5,2),
			statistical_summary JSONB,
			value_distributions JSONB,
			correlation_matrix JSONB,
			outlier_count BIGINT,
			outlier_percentage DECIMAL(5,2),
			data_source VARCHAR(255),
			source_system VARCHAR(255),
			collection_method VARCHAR(255),
			collection_start_date DATE,
			collection_end_date DATE,
			collection_frequency VARCHAR(50),
			parent_dataset_id UUID REFERENCES dataset_metadata(id),
			derivation_method VARCHAR(255),
			transformation_pipeline JSONB,
			is_labeled BOOLEAN DEFAULT FALSE,
			label_columns TEXT[],
			label_type VARCHAR(50),
			label_distribution JSONB,
			labeling_method VARCHAR(100),
			labeling_tool VARCHAR(100),
			labeling_quality_score DECIMAL(5,4),
			annotation_agreement_score DECIMAL(5,4),
			labeled_by TEXT[],
			data_license VARCHAR(100),
			license_url VARCHAR(500),
			license_restrictions JSONB,
			attribution_required BOOLEAN DEFAULT FALSE,
			attribution_text TEXT,
			usage_restrictions TEXT,
			allowed_use_cases TEXT[],
			prohibited_use_cases TEXT[],
			contains_pii BOOLEAN DEFAULT FALSE,
			pii_columns TEXT[],
			anonymization_applied BOOLEAN DEFAULT FALSE,
			anonymization_method VARCHAR(100),
			privacy_level VARCHAR(50),
			gdpr_compliant BOOLEAN DEFAULT FALSE,
			hipaa_compliant BOOLEAN DEFAULT FALSE,
			data_retention_days INTEGER,
			data_residency VARCHAR(100),
			encryption_at_rest BOOLEAN DEFAULT FALSE,
			encryption_method VARCHAR(100),
			access_classification VARCHAR(50),
			sensitivity_level VARCHAR(50),
			contains_sensitive_data BOOLEAN DEFAULT FALSE,
			sensitive_data_types TEXT[],
			validation_rules JSONB,
			validation_status VARCHAR(50),
			validation_errors JSONB,
			test_split_percentage DECIMAL(5,2),
			train_split_percentage DECIMAL(5,2),
			validation_split_percentage DECIMAL(5,2),
			random_seed INTEGER,
			stratified_split BOOLEAN DEFAULT FALSE,
			version_notes TEXT,
			semantic_version VARCHAR(50),
			is_snapshot BOOLEAN DEFAULT FALSE,
			snapshot_timestamp TIMESTAMP WITH TIME ZONE,
			checksum_sha256 VARCHAR(64) NOT NULL,
			checksum_sha512 VARCHAR(128),
			checksum_algorithm VARCHAR(50) DEFAULT 'sha256',
			download_count INTEGER DEFAULT 0,
			view_count INTEGER DEFAULT 0,
			last_accessed_at TIMESTAMP WITH TIME ZONE,
			access_frequency VARCHAR(50),
			popularity_score DECIMAL(5,2),
			temporal_coverage_start TIMESTAMP WITH TIME ZONE,
			temporal_coverage_end TIMESTAMP WITH TIME ZONE,
			temporal_granularity VARCHAR(50),
			is_time_series BOOLEAN DEFAULT FALSE,
			time_series_frequency VARCHAR(50),
			has_geospatial_data BOOLEAN DEFAULT FALSE,
			geospatial_columns TEXT[],
			geographic_coverage JSONB,
			coordinate_system VARCHAR(100),
			spatial_resolution VARCHAR(100),
			tags TEXT[],
			use_case VARCHAR(255),
			domain VARCHAR(100),
			subject_area VARCHAR(100),
			keywords TEXT[],
			created_by VARCHAR(255),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			published_at TIMESTAMP WITH TIME ZONE,
			deprecated_at TIMESTAMP WITH TIME ZONE,
			expiration_date TIMESTAMP WITH TIME ZONE,
			documentation_url VARCHAR(500),
			data_dictionary_url VARCHAR(500),
			sample_notebook_url VARCHAR(500),
			schema_registry_url VARCHAR(500),
			related_papers TEXT[],
			additional_metadata JSONB,
			custom_fields JSONB,
			UNIQUE(tenant_id, dataset_name, dataset_version),
			CHECK (total_size_bytes > 0),
			CHECK (row_count >= 0),
			CHECK (completeness_score IS NULL OR (completeness_score >= 0 AND completeness_score <= 1)),
			CHECK (uniqueness_score IS NULL OR (uniqueness_score >= 0 AND uniqueness_score <= 1)),
			CHECK (validity_score IS NULL OR (validity_score >= 0 AND validity_score <= 1)),
			CHECK (consistency_score IS NULL OR (consistency_score >= 0 AND consistency_score <= 1)),
			CHECK (overall_quality_score IS NULL OR (overall_quality_score >= 0 AND overall_quality_score <= 1))
		)`,

		// Dataset Version History
		`CREATE TABLE IF NOT EXISTS dataset_version_history (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			dataset_name VARCHAR(255) NOT NULL,
			from_version VARCHAR(100),
			to_version VARCHAR(100) NOT NULL,
			version_type VARCHAR(50) NOT NULL,
			change_summary TEXT NOT NULL,
			schema_changes JSONB,
			data_changes JSONB,
			breaking_changes BOOLEAN DEFAULT FALSE,
			migration_required BOOLEAN DEFAULT FALSE,
			migration_script TEXT,
			changed_by VARCHAR(255),
			changed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// Dataset Quality Metrics
		`CREATE TABLE IF NOT EXISTS dataset_quality_metrics (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			dataset_metadata_id UUID NOT NULL REFERENCES dataset_metadata(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL,
			measured_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			total_cells BIGINT,
			non_null_cells BIGINT,
			null_cells BIGINT,
			completeness_by_column JSONB,
			unique_rows BIGINT,
			duplicate_rows BIGINT,
			uniqueness_by_column JSONB,
			valid_values BIGINT,
			invalid_values BIGINT,
			validity_by_column JSONB,
			validation_errors JSONB,
			consistency_violations INTEGER,
			consistency_rules_checked INTEGER,
			consistency_by_rule JSONB,
			accurate_values BIGINT,
			inaccurate_values BIGINT,
			accuracy_by_column JSONB,
			anomaly_count INTEGER,
			anomaly_percentage DECIMAL(5,2),
			anomalies_by_column JSONB,
			anomaly_detection_method VARCHAR(100),
			freshness_score DECIMAL(5,4),
			latency_minutes DECIMAL(10,2),
			overall_quality_score DECIMAL(5,4),
			fitness_for_use_score DECIMAL(5,4),
			quality_issues JSONB,
			recommendations TEXT[],
			measured_by VARCHAR(255),
			measurement_method VARCHAR(100)
		)`,

		// Dataset Lineage
		`CREATE TABLE IF NOT EXISTS dataset_lineage (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			dataset_id UUID NOT NULL REFERENCES dataset_metadata(id) ON DELETE CASCADE,
			source_dataset_id UUID REFERENCES dataset_metadata(id) ON DELETE SET NULL,
			source_dataset_name VARCHAR(255),
			source_dataset_version VARCHAR(100),
			transformation_type VARCHAR(100) NOT NULL,
			transformation_code TEXT,
			transformation_tool VARCHAR(100),
			transformation_params JSONB,
			lineage_level INTEGER DEFAULT 1,
			is_direct_parent BOOLEAN DEFAULT TRUE,
			relationship_type VARCHAR(50),
			executed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			executed_by VARCHAR(255),
			execution_duration_seconds INTEGER,
			rows_input BIGINT,
			rows_output BIGINT,
			rows_affected BIGINT,
			columns_used TEXT[],
			notes TEXT,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
		)`,

		// Dataset Access Logs
		`CREATE TABLE IF NOT EXISTS dataset_access_logs (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			dataset_metadata_id UUID NOT NULL REFERENCES dataset_metadata(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL,
			accessed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			accessed_by VARCHAR(255) NOT NULL,
			user_id UUID,
			ip_address INET,
			user_agent TEXT,
			access_type VARCHAR(50) NOT NULL,
			access_method VARCHAR(50),
			query_executed TEXT,
			columns_accessed TEXT[],
			rows_accessed BIGINT,
			access_purpose VARCHAR(255),
			project_name VARCHAR(255),
			access_approved BOOLEAN DEFAULT TRUE,
			approval_reference VARCHAR(255),
			response_time_ms INTEGER,
			data_transferred_bytes BIGINT,
			compliance_acknowledged BOOLEAN DEFAULT FALSE,
			terms_accepted BOOLEAN DEFAULT FALSE,
			data_usage_agreement_id UUID,
			access_status VARCHAR(50) DEFAULT 'success',
			error_message TEXT,
			session_id UUID,
			request_id UUID
		)`,

		// Dataset Relationships
		`CREATE TABLE IF NOT EXISTS dataset_relationships (
			id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
			tenant_id UUID NOT NULL,
			dataset_id UUID NOT NULL REFERENCES dataset_metadata(id) ON DELETE CASCADE,
			related_dataset_id UUID NOT NULL REFERENCES dataset_metadata(id) ON DELETE CASCADE,
			relationship_type VARCHAR(100) NOT NULL,
			relationship_description TEXT,
			relationship_metadata JSONB,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			created_by VARCHAR(255),
			UNIQUE(dataset_id, related_dataset_id, relationship_type),
			CHECK (dataset_id != related_dataset_id)
		)`,

		// Dataset Indexes
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_tenant ON dataset_metadata(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_artifact ON dataset_metadata(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_name_version ON dataset_metadata(dataset_name, dataset_version)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_type ON dataset_metadata(dataset_type)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_format ON dataset_metadata(file_format)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_created_at ON dataset_metadata(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_tags ON dataset_metadata USING GIN(tags)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_use_case ON dataset_metadata(use_case)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_domain ON dataset_metadata(domain)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_parent ON dataset_metadata(parent_dataset_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_checksum ON dataset_metadata(checksum_sha256)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_keywords ON dataset_metadata USING GIN(keywords)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_pii ON dataset_metadata(contains_pii) WHERE contains_pii = TRUE`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_quality ON dataset_metadata(overall_quality_score) WHERE overall_quality_score IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_version_history_tenant ON dataset_version_history(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_version_history_name ON dataset_version_history(dataset_name)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_version_history_changed_at ON dataset_version_history(changed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_quality_dataset ON dataset_quality_metrics(dataset_metadata_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_quality_tenant ON dataset_quality_metrics(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_quality_measured_at ON dataset_quality_metrics(measured_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_quality_overall_score ON dataset_quality_metrics(overall_quality_score)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_dataset ON dataset_lineage(dataset_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_source ON dataset_lineage(source_dataset_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_tenant ON dataset_lineage(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_type ON dataset_lineage(transformation_type)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_executed_at ON dataset_lineage(executed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_access_dataset ON dataset_access_logs(dataset_metadata_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_access_tenant ON dataset_access_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_access_user ON dataset_access_logs(accessed_by)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_access_timestamp ON dataset_access_logs(accessed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_access_type ON dataset_access_logs(access_type)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_relationships_dataset ON dataset_relationships(dataset_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_relationships_related ON dataset_relationships(related_dataset_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_relationships_tenant ON dataset_relationships(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_relationships_type ON dataset_relationships(relationship_type)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_schema ON dataset_metadata USING GIN(schema_definition)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_statistics ON dataset_metadata USING GIN(statistical_summary)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_metadata_custom ON dataset_metadata USING GIN(custom_fields)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_quality_validity ON dataset_quality_metrics USING GIN(validity_by_column)`,
		`CREATE INDEX IF NOT EXISTS idx_dataset_lineage_params ON dataset_lineage USING GIN(transformation_params)`,

		// Dataset Functions and Triggers
		`CREATE OR REPLACE FUNCTION calculate_dataset_quality_score(p_dataset_id UUID) RETURNS DECIMAL(5,4) AS $$
		DECLARE
			v_completeness DECIMAL(5,4);
			v_uniqueness DECIMAL(5,4);
			v_validity DECIMAL(5,4);
			v_consistency DECIMAL(5,4);
			v_quality_score DECIMAL(5,4);
		BEGIN
			SELECT COALESCE(completeness_score, 0), COALESCE(uniqueness_score, 0),
				   COALESCE(validity_score, 0), COALESCE(consistency_score, 0)
			INTO v_completeness, v_uniqueness, v_validity, v_consistency
			FROM dataset_metadata WHERE id = p_dataset_id;
			v_quality_score := (v_completeness * 0.3) + (v_validity * 0.3) + 
							   (v_uniqueness * 0.2) + (v_consistency * 0.2);
			UPDATE dataset_metadata SET overall_quality_score = v_quality_score WHERE id = p_dataset_id;
			RETURN v_quality_score;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION update_dataset_access_count() RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.access_type = 'download' THEN
				UPDATE dataset_metadata SET download_count = download_count + 1, 
					last_accessed_at = NEW.accessed_at WHERE id = NEW.dataset_metadata_id;
			ELSIF NEW.access_type = 'view' THEN
				UPDATE dataset_metadata SET view_count = view_count + 1, 
					last_accessed_at = NEW.accessed_at WHERE id = NEW.dataset_metadata_id;
			ELSE
				UPDATE dataset_metadata SET last_accessed_at = NEW.accessed_at WHERE id = NEW.dataset_metadata_id;
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_dataset_access_count ON dataset_access_logs;
			CREATE TRIGGER trigger_update_dataset_access_count 
			 AFTER INSERT ON dataset_access_logs FOR EACH ROW 
			 EXECUTE FUNCTION update_dataset_access_count();
		END $$`,

		`CREATE OR REPLACE FUNCTION update_dataset_updated_at() RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_dataset_updated_at ON dataset_metadata;
			CREATE TRIGGER trigger_update_dataset_updated_at 
			 BEFORE UPDATE ON dataset_metadata FOR EACH ROW 
			 EXECUTE FUNCTION update_dataset_updated_at();
		END $$`,

		// Dataset Comments
		`COMMENT ON TABLE dataset_metadata IS 'Comprehensive metadata for datasets including format, schema, quality, and lineage'`,
		`COMMENT ON TABLE dataset_version_history IS 'Tracks changes and evolution of dataset versions'`,
		`COMMENT ON TABLE dataset_quality_metrics IS 'Detailed quality metrics for datasets tracked over time'`,
		`COMMENT ON TABLE dataset_lineage IS 'Tracks data lineage, provenance, and transformations'`,
		`COMMENT ON TABLE dataset_access_logs IS 'Audit log of all dataset access for compliance and usage tracking'`,
		`COMMENT ON TABLE dataset_relationships IS 'Links related datasets such as train/test splits'`,

		// ============================================
		// MIGRATION 017: SECURITY TOOLS TENANT SUPPORT
		// ============================================
		// Purpose: Track installed security scanning tools per tenant
		// Date: 2025-12-02

		// Create security_tools table
		`CREATE TABLE IF NOT EXISTS security_tools (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL,
			tool_name VARCHAR(255) NOT NULL,
			display_name VARCHAR(255),
			version VARCHAR(100),
			category VARCHAR(100) DEFAULT 'scanner',
			status VARCHAR(50) DEFAULT 'active',
			is_available BOOLEAN DEFAULT true,
			health_status VARCHAR(50) DEFAULT 'healthy',
			installation_method VARCHAR(100),
			configuration JSONB DEFAULT '{}',
			supported_types TEXT[] DEFAULT '{}',
			capabilities TEXT[] DEFAULT '{}',
			installation_date TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			last_health_check TIMESTAMP WITH TIME ZONE,
			last_updated TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			created_by UUID,
			FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			FOREIGN KEY (created_by) REFERENCES users(user_id) ON DELETE SET NULL,
			UNIQUE(tenant_id, tool_name)
		)`,

		// Create indexes for security_tools
		`CREATE INDEX IF NOT EXISTS idx_security_tools_tenant ON security_tools(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_security_tools_status ON security_tools(tenant_id, status)`,
		`CREATE INDEX IF NOT EXISTS idx_security_tools_category ON security_tools(tenant_id, category)`,
		`CREATE INDEX IF NOT EXISTS idx_security_tools_available ON security_tools(tenant_id, is_available)`,

		// Create tool statistics table
		`CREATE TABLE IF NOT EXISTS tool_statistics (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tool_id UUID NOT NULL,
			tenant_id UUID NOT NULL,
			scan_date DATE NOT NULL DEFAULT CURRENT_DATE,
			total_scans INTEGER DEFAULT 0,
			successful_scans INTEGER DEFAULT 0,
			failed_scans INTEGER DEFAULT 0,
			total_scan_time_ms BIGINT DEFAULT 0,
			vulnerabilities_found JSONB DEFAULT '{}',
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (tool_id) REFERENCES security_tools(id) ON DELETE CASCADE,
			FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			UNIQUE(tool_id, tenant_id, scan_date)
		)`,

		// Create indexes for statistics
		`CREATE INDEX IF NOT EXISTS idx_tool_stats_tool ON tool_statistics(tool_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tool_stats_tenant ON tool_statistics(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tool_stats_date ON tool_statistics(tenant_id, scan_date DESC)`,

		// Create tool_workflows junction table
		`CREATE TABLE IF NOT EXISTS tool_workflows (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tool_id UUID NOT NULL,
			workflow_name VARCHAR(255) NOT NULL,
			tenant_id UUID NOT NULL,
			is_required BOOLEAN DEFAULT false,
			execution_order INTEGER DEFAULT 0,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (tool_id) REFERENCES security_tools(id) ON DELETE CASCADE,
			FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			UNIQUE(tool_id, workflow_name, tenant_id)
		)`,

		// Create indexes for tool_workflows
		`CREATE INDEX IF NOT EXISTS idx_tool_workflows_tool ON tool_workflows(tool_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tool_workflows_tenant ON tool_workflows(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_tool_workflows_name ON tool_workflows(tenant_id, workflow_name)`,

		// Create trigger function for security_tools
		`CREATE OR REPLACE FUNCTION update_security_tools_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		// Create triggers
		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS security_tools_updated_at ON security_tools;
			CREATE TRIGGER security_tools_updated_at
				BEFORE UPDATE ON security_tools
				FOR EACH ROW
				EXECUTE FUNCTION update_security_tools_updated_at();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS tool_statistics_updated_at ON tool_statistics;
			CREATE TRIGGER tool_statistics_updated_at
				BEFORE UPDATE ON tool_statistics
				FOR EACH ROW
				EXECUTE FUNCTION update_security_tools_updated_at();
		END $$`,

		// Insert default tools for existing tenants - Bandit
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'Bandit',
			'Bandit - Python Security Scanner',
			'1.7.5',
			'scanner',
			'builtin',
			ARRAY['python', 'pypi', 'wheel', 'sdist'],
			ARRAY['code_analysis', 'vulnerability_scan', 'security_issues']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Bandit'
		)`,

		// Safety
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'Safety',
			'Safety - Python Dependency Checker',
			'3.7.0',
			'scanner',
			'builtin',
			ARRAY['python', 'pypi', 'requirements'],
			ARRAY['dependency_check', 'vulnerability_scan', 'cve_detection']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Safety'
		)`,

		// Trivy
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'Trivy',
			'Trivy OS/Container Scanner',
			'0.48.0',
			'scanner',
			'builtin',
			ARRAY['docker', 'generic', 'maven', 'npm', 'pypi'],
			ARRAY['vulnerability_scan', 'sbom_generation', 'container_scan']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Trivy'
		)`,

		// Syft/Grype
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'Syft/Grype',
			'Syft/Grype - SBOM & Vulnerability Scanner',
			'0.98.0',
			'scanner',
			'builtin',
			ARRAY['docker', 'npm', 'maven', 'pypi', 'generic'],
			ARRAY['sbom_generation', 'vulnerability_scan', 'dependency_analysis']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Syft/Grype'
		)`,

		// TruffleHog
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'TruffleHog Secret Scanner',
			'TruffleHog - Secret Scanner',
			'3.63.0',
			'scanner',
			'builtin',
			ARRAY['generic', 'docker', 'git', 'archive'],
			ARRAY['secret_scanning', 'credential_detection', 'api_key_detection']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'TruffleHog Secret Scanner'
		)`,

		// OSV-Scanner
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'OSV-Scanner (SBOM-based CVE)',
			'OSV-Scanner - Open Source Vulnerability Scanner',
			'1.5.0',
			'scanner',
			'builtin',
			ARRAY['sbom', 'generic', 'maven', 'npm', 'pypi', 'docker'],
			ARRAY['vulnerability_scan', 'sbom_analysis', 'cve_detection']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'OSV-Scanner (SBOM-based CVE)'
		)`,

		// OWASP Dep-Scan
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'OWASP Dep-Scan',
			'OWASP Dependency Scanner',
			'5.0.0',
			'scanner',
			'builtin',
			ARRAY['npm', 'maven', 'pypi', 'docker'],
			ARRAY['dependency_scan', 'vulnerability_detection', 'license_check']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'OWASP Dep-Scan'
		)`,

		// NPM Package Scanner
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT 
			t.tenant_id,
			'NPM Package Scanner (OWASP dep-scan + Blint)',
			'NPM Package Scanner',
			'1.0.0',
			'scanner',
			'builtin',
			ARRAY['npm', 'nodejs', 'javascript'],
			ARRAY['package_scan', 'vulnerability_detection', 'dependency_analysis']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st 
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'NPM Package Scanner (OWASP dep-scan + Blint)'
		)`,

		// Versioned tenant settings (optimistic concurrency + restore)
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS settings_version BIGINT NOT NULL DEFAULT 1`,
		`ALTER TABLE IF EXISTS tenant_settings_changes_history ADD COLUMN IF NOT EXISTS version BIGINT`,

		// Tenant lifecycle: active -> suspended -> pending_deletion (grace period) -> purged
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'active'`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMP`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS suspension_reason TEXT`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS deletion_requested_at TIMESTAMP`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS deletion_requested_by UUID`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS purge_after TIMESTAMP`,
		`UPDATE tenants SET status = 'suspended', suspended_at = COALESCE(suspended_at, CURRENT_TIMESTAMP)
			WHERE is_active = false AND status = 'active'`,
		`DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_status_check') THEN
				ALTER TABLE tenants ADD CONSTRAINT tenants_status_check
					CHECK (status IN ('active', 'suspended', 'pending_deletion'));
			END IF;
		END $$`,
		`CREATE INDEX IF NOT EXISTS idx_tenants_purge_after ON tenants(purge_after) WHERE status = 'pending_deletion'`,

		// Append-only audit trail for tenant management and tenant settings changes
		`CREATE TABLE IF NOT EXISTS tenant_audit_log (
			id BIGSERIAL PRIMARY KEY,
			tenant_id UUID NOT NULL,
			actor_user_id UUID,
			actor_tenant_id UUID,
			actor_is_super_admin BOOLEAN NOT NULL DEFAULT false,
			action VARCHAR(255) NOT NULL,
			route TEXT,
			status_code INTEGER,
			ip_address VARCHAR(64),
			user_agent TEXT,
			request_id VARCHAR(128),
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`ALTER TABLE tenant_audit_log ADD COLUMN IF NOT EXISTS details JSONB`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_audit_log_tenant ON tenant_audit_log(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_audit_log_actor ON tenant_audit_log(actor_user_id)`,
		`CREATE OR REPLACE FUNCTION tenant_audit_log_immutable() RETURNS trigger AS $$
		BEGIN
			RAISE EXCEPTION 'tenant_audit_log is append-only';
		END;
		$$ LANGUAGE plpgsql`,
		`DROP TRIGGER IF EXISTS trg_tenant_audit_log_immutable ON tenant_audit_log`,
		`CREATE TRIGGER trg_tenant_audit_log_immutable BEFORE UPDATE OR DELETE ON tenant_audit_log
			FOR EACH ROW EXECUTE FUNCTION tenant_audit_log_immutable()`,

		// Embedded & IoT scanners
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT t.tenant_id, 'Embedded Integrity Scanner', 'Embedded Integrity Scanner', '1.0.0', 'scanner', 'builtin',
			ARRAY['firmware', 'sdk', 'fpga', 'ota'],
			ARRAY['integrity_check', 'format_validation']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Embedded Integrity Scanner'
		)`,
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT t.tenant_id, 'Firmware Analysis Scanner', 'Firmware Analysis Scanner', '1.0.0', 'scanner', 'builtin',
			ARRAY['firmware', 'ota'],
			ARRAY['secret_detection', 'credential_detection', 'entropy_analysis']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Firmware Analysis Scanner'
		)`,
		`INSERT INTO security_tools (tenant_id, tool_name, display_name, version, category, installation_method, supported_types, capabilities)
		SELECT t.tenant_id, 'Firmware SBOM Scanner', 'Firmware SBOM Scanner', '1.0.0', 'scanner', 'builtin',
			ARRAY['firmware', 'ota'],
			ARRAY['sbom_validation', 'sbom_analysis', 'vulnerability_scan']
		FROM tenants t
		WHERE NOT EXISTS (
			SELECT 1 FROM security_tools st
			WHERE st.tenant_id = t.tenant_id AND st.tool_name = 'Firmware SBOM Scanner'
		)`,

		// ============================================
		// Embedded & IoT repositories (firmware, sdk, fpga, ota)
		// ============================================

		// Per-artifact hardware metadata and Cosign verification state
		`CREATE TABLE IF NOT EXISTS embedded_artifact_metadata (
			artifact_id UUID PRIMARY KEY REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
			artifact_type VARCHAR(50) NOT NULL,
			hw_target VARCHAR(100),
			soc VARCHAR(100),
			board VARCHAR(100),
			hw_revision VARCHAR(50),
			min_version VARCHAR(100),
			sbom_ref TEXT,
			signature_status VARCHAR(20) NOT NULL DEFAULT 'unsigned'
				CHECK (signature_status IN ('unsigned', 'verified', 'invalid', 'error')),
			signature_method VARCHAR(50),
			signed_by TEXT,
			signature_material JSONB,
			verified_at TIMESTAMP,
			verification_error TEXT,
			extra JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_embedded_meta_tenant ON embedded_artifact_metadata(tenant_id, repository_id)`,
		`CREATE INDEX IF NOT EXISTS idx_embedded_meta_hw ON embedded_artifact_metadata(tenant_id, hw_target)`,

		// Per-repository trust policy
		`CREATE TABLE IF NOT EXISTS embedded_trust_policies (
			repository_id UUID PRIMARY KEY REFERENCES repositories(repository_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			require_signature BOOLEAN NOT NULL DEFAULT false,
			cosign_public_key TEXT,
			certificate_identity TEXT,
			certificate_oidc_issuer TEXT,
			ignore_tlog BOOLEAN NOT NULL DEFAULT false,
			enforce_anti_downgrade BOOLEAN NOT NULL DEFAULT true,
			auto_halt_failure_pct INTEGER NOT NULL DEFAULT 10 CHECK (auto_halt_failure_pct BETWEEN 1 AND 100),
			auto_halt_min_reports INTEGER NOT NULL DEFAULT 5 CHECK (auto_halt_min_reports >= 1),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// OTA releases (staged rollout of an artifact to a channel / device group)
		`CREATE TABLE IF NOT EXISTS ota_releases (
			release_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			repository_id UUID NOT NULL REFERENCES repositories(repository_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			version VARCHAR(100) NOT NULL,
			channel VARCHAR(50) NOT NULL DEFAULT 'stable',
			target_group VARCHAR(100) NOT NULL DEFAULT 'all',
			hw_target VARCHAR(100),
			min_version VARCHAR(100),
			rollout_pct INTEGER NOT NULL DEFAULT 0 CHECK (rollout_pct BETWEEN 0 AND 100),
			status VARCHAR(20) NOT NULL DEFAULT 'draft'
				CHECK (status IN ('draft', 'rolling_out', 'paused', 'completed', 'rolled_back', 'superseded')),
			supersedes UUID REFERENCES ota_releases(release_id) ON DELETE SET NULL,
			release_notes TEXT,
			created_by VARCHAR(255),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(artifact_id, channel, target_group)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ota_releases_lookup ON ota_releases(tenant_id, repository_id, channel, status)`,

		// Device reports (one row per device per release)
		`CREATE TABLE IF NOT EXISTS ota_device_reports (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			release_id UUID NOT NULL REFERENCES ota_releases(release_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			device_id VARCHAR(255) NOT NULL,
			from_version VARCHAR(100),
			status VARCHAR(20) NOT NULL CHECK (status IN ('offered', 'downloaded', 'installed', 'failed', 'rolled_back')),
			error TEXT,
			reported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(release_id, device_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ota_reports_release ON ota_device_reports(release_id, status)`,

		// SBOM ingestion for embedded artifacts (CRA Annex I: machine-readable SBOM per product).
		// One current document per artifact; the original bytes are kept so the hash matches the publisher's file.
		`ALTER TABLE embedded_trust_policies ADD COLUMN IF NOT EXISTS require_sbom BOOLEAN NOT NULL DEFAULT false`,
		`CREATE TABLE IF NOT EXISTS artifact_sboms (
			sbom_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL UNIQUE REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			format VARCHAR(20) NOT NULL CHECK (format IN ('cyclonedx', 'spdx')),
			spec_version VARCHAR(20) NOT NULL,
			source VARCHAR(20) NOT NULL CHECK (source IN ('uploaded', 'extracted')),
			source_path TEXT,
			sha256 CHAR(64) NOT NULL,
			size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
			component_count INTEGER NOT NULL CHECK (component_count > 0),
			missing_version_count INTEGER NOT NULL DEFAULT 0,
			missing_purl_count INTEGER NOT NULL DEFAULT 0,
			document BYTEA NOT NULL,
			created_by VARCHAR(255),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_sboms_tenant ON artifact_sboms(tenant_id)`,
		// SBOMs generated by the scanner (syft) are a third source
		`ALTER TABLE artifact_sboms DROP CONSTRAINT IF EXISTS artifact_sboms_source_check`,
		`ALTER TABLE artifact_sboms ADD CONSTRAINT artifact_sboms_source_check CHECK (source IN ('uploaded', 'extracted', 'generated'))`,
		`CREATE TABLE IF NOT EXISTS artifact_sbom_components (
			component_id BIGSERIAL PRIMARY KEY,
			sbom_id UUID NOT NULL REFERENCES artifact_sboms(sbom_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			version TEXT,
			purl TEXT,
			component_type VARCHAR(50),
			supplier TEXT,
			licenses TEXT[]
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sbom_components_sbom ON artifact_sbom_components(sbom_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sbom_components_name ON artifact_sbom_components(tenant_id, lower(name))`,

		// Table comments
		`COMMENT ON TABLE security_tools IS 'Tracks installed security scanning tools per tenant'`,
		`COMMENT ON TABLE tool_statistics IS 'Daily statistics for each security tool'`,
		`COMMENT ON TABLE tool_workflows IS 'Junction table linking tools to workflows'`,
		`COMMENT ON COLUMN security_tools.installation_method IS 'How the tool was installed: builtin (pre-installed), docker, pip, binary'`,
		`COMMENT ON COLUMN security_tools.configuration IS 'Tool-specific configuration as JSON'`,
		`COMMENT ON COLUMN tool_statistics.vulnerabilities_found IS 'Count of vulnerabilities by severity level'`,

		// ============================================
		// 018: RETENTION ENHANCEMENTS
		// ============================================

		// Retention Records table (enhanced with more tracking capabilities)
		`CREATE TABLE IF NOT EXISTS retention_records (
			record_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			policy_id UUID NOT NULL REFERENCES compliance_policies(policy_id) ON DELETE RESTRICT,
			retention_days INTEGER NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			grace_period_days INTEGER DEFAULT 30,
			grace_period_expires_at TIMESTAMP NOT NULL,
			status VARCHAR(50) DEFAULT 'active' CHECK (status IN ('active', 'expiring_soon', 'grace_period', 'expired', 'deleted', 'cancelled')),
			notifications_sent INTEGER DEFAULT 0,
			last_notified_at TIMESTAMP,
			deletion_scheduled_at TIMESTAMP,
			deleted_at TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			notes TEXT,
			UNIQUE(tenant_id, artifact_id, policy_id)
		)`,

		// Retention Notifications table
		`CREATE TABLE IF NOT EXISTS retention_notifications (
			notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			retention_record_id UUID NOT NULL REFERENCES retention_records(record_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			notification_type VARCHAR(50) NOT NULL CHECK (notification_type IN ('warning', 'grace_period', 'final_notice', 'deleted', 'cancelled')),
			recipients JSONB NOT NULL,
			subject VARCHAR(500) NOT NULL,
			message TEXT NOT NULL,
			days_until_expiry INTEGER,
			sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			status VARCHAR(50) DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'cancelled')),
			error_message TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Deletion Queue table (enhanced)
		`CREATE TABLE IF NOT EXISTS deletion_queue (
			queue_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			retention_record_id UUID REFERENCES retention_records(record_id) ON DELETE SET NULL,
			scheduled_by VARCHAR(255) NOT NULL,
			reason VARCHAR(500) NOT NULL,
			scheduled_at TIMESTAMP NOT NULL,
			executed_at TIMESTAMP,
			status VARCHAR(50) DEFAULT 'pending' CHECK (status IN ('pending', 'executing', 'completed', 'failed', 'cancelled')),
			error_message TEXT,
			retry_count INTEGER DEFAULT 0,
			priority INTEGER DEFAULT 5 CHECK (priority >= 1 AND priority <= 10),
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Retention Enforcement Log table
		`CREATE TABLE IF NOT EXISTS retention_enforcement_logs (
			log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_id UUID REFERENCES compliance_policies(policy_id) ON DELETE SET NULL,
			started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			completed_at TIMESTAMP,
			status VARCHAR(50) DEFAULT 'running' CHECK (status IN ('running', 'completed', 'failed', 'partial')),
			artifacts_evaluated INTEGER DEFAULT 0,
			artifacts_expired INTEGER DEFAULT 0,
			artifacts_deleted INTEGER DEFAULT 0,
			notifications_sent INTEGER DEFAULT 0,
			errors JSONB,
			duration_ms BIGINT,
			space_reclaimed_bytes BIGINT DEFAULT 0,
			triggered_by VARCHAR(100) DEFAULT 'scheduler' CHECK (triggered_by IN ('scheduler', 'manual', 'api'))
		)`,

		// Retention Alerts table
		`CREATE TABLE IF NOT EXISTS retention_alerts (
			alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			alert_type VARCHAR(100) NOT NULL CHECK (alert_type IN ('expiring', 'failed_deletion', 'grace_period_ending', 'policy_violation', 'system_error')),
			severity VARCHAR(50) NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			policy_id UUID REFERENCES compliance_policies(policy_id) ON DELETE SET NULL,
			title VARCHAR(500) NOT NULL,
			description TEXT NOT NULL,
			affected_count INTEGER DEFAULT 1,
			action_required TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			resolved_at TIMESTAMP,
			status VARCHAR(50) DEFAULT 'active' CHECK (status IN ('active', 'acknowledged', 'resolved', 'ignored'))
		)`,

		// Create indexes for retention_records
		`CREATE INDEX IF NOT EXISTS idx_retention_records_tenant_id ON retention_records(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_records_artifact_id ON retention_records(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_records_policy_id ON retention_records(policy_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_records_expires_at ON retention_records(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_records_status ON retention_records(status)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_records_grace_period_expires ON retention_records(grace_period_expires_at)`,

		// Create indexes for retention_notifications
		`CREATE INDEX IF NOT EXISTS idx_retention_notifications_record_id ON retention_notifications(retention_record_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_notifications_artifact_id ON retention_notifications(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_notifications_status ON retention_notifications(status)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_notifications_sent_at ON retention_notifications(sent_at)`,

		// Create indexes for deletion_queue
		`CREATE INDEX IF NOT EXISTS idx_deletion_queue_tenant_id ON deletion_queue(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_deletion_queue_artifact_id ON deletion_queue(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_deletion_queue_status ON deletion_queue(status)`,
		`CREATE INDEX IF NOT EXISTS idx_deletion_queue_scheduled_at ON deletion_queue(scheduled_at)`,
		`CREATE INDEX IF NOT EXISTS idx_deletion_queue_priority ON deletion_queue(priority DESC)`,

		// Create indexes for retention_enforcement_logs
		`CREATE INDEX IF NOT EXISTS idx_retention_enforcement_logs_tenant_id ON retention_enforcement_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_enforcement_logs_policy_id ON retention_enforcement_logs(policy_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_enforcement_logs_started_at ON retention_enforcement_logs(started_at)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_enforcement_logs_status ON retention_enforcement_logs(status)`,

		// Create indexes for retention_alerts
		`CREATE INDEX IF NOT EXISTS idx_retention_alerts_tenant_id ON retention_alerts(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_alerts_status ON retention_alerts(status)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_alerts_severity ON retention_alerts(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_retention_alerts_created_at ON retention_alerts(created_at)`,

		// Create trigger function for retention record timestamp updates
		`CREATE OR REPLACE FUNCTION update_retention_record_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		// Create triggers for retention tables
		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS retention_records_update_timestamp ON retention_records;
			CREATE TRIGGER retention_records_update_timestamp
			BEFORE UPDATE ON retention_records
			FOR EACH ROW
			EXECUTE FUNCTION update_retention_record_timestamp();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS deletion_queue_update_timestamp ON deletion_queue;
			CREATE TRIGGER deletion_queue_update_timestamp
			BEFORE UPDATE ON deletion_queue
			FOR EACH ROW
			EXECUTE FUNCTION update_retention_record_timestamp();
		END $$`,

		// Create view for retention dashboard metrics
		`CREATE OR REPLACE VIEW retention_dashboard_metrics AS
		SELECT 
			rr.tenant_id,
			COUNT(DISTINCT rr.artifact_id) as total_artifacts,
			COUNT(*) FILTER (WHERE rr.status = 'active') as active_records,
			COUNT(*) FILTER (WHERE rr.expires_at <= CURRENT_TIMESTAMP + INTERVAL '7 days' AND rr.status = 'active') as expiring_within_7_days,
			COUNT(*) FILTER (WHERE rr.expires_at <= CURRENT_TIMESTAMP + INTERVAL '30 days' AND rr.status = 'active') as expiring_within_30_days,
			COUNT(*) FILTER (WHERE rr.status = 'grace_period') as in_grace_period,
			COUNT(*) FILTER (WHERE rr.status = 'expired') as expired_awaiting_deletion,
			COUNT(*) FILTER (WHERE rr.deleted_at >= CURRENT_TIMESTAMP - INTERVAL '30 days') as deleted_this_month,
			COALESCE(SUM(a.size) FILTER (WHERE rr.deleted_at >= CURRENT_TIMESTAMP - INTERVAL '30 days'), 0) as space_reclaimed_bytes,
			ROUND(
				(COUNT(*) FILTER (WHERE rr.status IN ('active', 'expiring_soon'))::NUMERIC / 
				 NULLIF(COUNT(*)::NUMERIC, 0) * 100), 2
			) as compliance_rate_percent,
			MAX(rel.completed_at) as last_enforcement_run
		FROM retention_records rr
		LEFT JOIN artifacts a ON rr.artifact_id = a.artifact_id
		LEFT JOIN retention_enforcement_logs rel ON rr.tenant_id = rel.tenant_id
		GROUP BY rr.tenant_id`,

		// Create view for retention policy effectiveness
		`CREATE OR REPLACE VIEW retention_policy_effectiveness AS
		SELECT 
			cp.policy_id,
			cp.name as policy_name,
			cp.tenant_id,
			(cp.rules::jsonb->>'retention_days')::INTEGER as retention_days,
			(cp.rules::jsonb->>'grace_period_days')::INTEGER as grace_period_days,
			cp.rules::jsonb->'artifact_types' as artifact_types,
			cp.status,
			COUNT(DISTINCT rr.artifact_id) as total_artifacts,
			COUNT(*) FILTER (WHERE rr.status = 'active') as active_records,
			COUNT(*) FILTER (WHERE rr.status = 'expired') as expired_records,
			COUNT(*) FILTER (WHERE rr.status = 'deleted') as deleted_records,
			COALESCE(SUM(a.size) FILTER (WHERE rr.deleted_at IS NOT NULL), 0) as space_reclaimed_bytes,
			COALESCE(SUM(rr.notifications_sent), 0) as total_notifications_sent,
			COALESCE(AVG(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - a.created_at))/86400), 0)::NUMERIC(10,2) as avg_artifact_age_days,
			ROUND(
				(COUNT(*) FILTER (WHERE rr.status IN ('active', 'expiring_soon'))::NUMERIC / 
				 NULLIF(COUNT(*)::NUMERIC, 0) * 100), 2
			) as compliance_score,
			cp.created_at,
			MAX(rel.completed_at) as last_enforced
		FROM compliance_policies cp
		LEFT JOIN retention_records rr ON cp.policy_id = rr.policy_id
		LEFT JOIN artifacts a ON rr.artifact_id = a.artifact_id
		LEFT JOIN retention_enforcement_logs rel ON cp.policy_id = rel.policy_id
		WHERE cp.type = 'data_retention'
		GROUP BY cp.policy_id, cp.name, cp.tenant_id, cp.rules, cp.status, cp.created_at`,

		// Comments for retention tables
		`COMMENT ON TABLE retention_records IS 'Tracks retention policy enforcement lifecycle for each artifact'`,
		`COMMENT ON TABLE retention_notifications IS 'Stores all retention-related notifications sent to users'`,
		`COMMENT ON TABLE deletion_queue IS 'Queue for managing artifact deletions with priority and retry logic'`,
		`COMMENT ON TABLE retention_enforcement_logs IS 'Audit log for retention policy enforcement runs'`,
		`COMMENT ON TABLE retention_alerts IS 'Active alerts requiring attention for retention policy compliance'`,
		`COMMENT ON VIEW retention_dashboard_metrics IS 'Aggregated metrics for retention policy compliance dashboard'`,
		`COMMENT ON VIEW retention_policy_effectiveness IS 'Detailed effectiveness metrics for each retention policy'`,

		// ============================================
		// 019: ENTERPRISE LEGAL HOLDS
		// ============================================

		// Never drop: legal holds must survive restarts and upgrades

		// Legal Holds Table
		`CREATE TABLE IF NOT EXISTS legal_holds (
			hold_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			case_number VARCHAR(100) NOT NULL,
			case_name VARCHAR(500) NOT NULL,
			legal_authority VARCHAR(500),
			reason TEXT NOT NULL,
			scope_type VARCHAR(20) NOT NULL CHECK (scope_type IN ('tenant', 'repository', 'artifact')),
			repository_id UUID,
			artifact_ids UUID[],
			start_date TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			end_date TIMESTAMP,
			expected_duration_days INTEGER,
			status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'released', 'expired', 'rejected')),
			creator_id UUID NOT NULL REFERENCES users(user_id),
			creator_comments TEXT,
			legal_approver_id UUID REFERENCES users(user_id),
			legal_approved_at TIMESTAMP,
			legal_comments TEXT,
			compliance_approver_id UUID REFERENCES users(user_id),
			compliance_approved_at TIMESTAMP,
			compliance_comments TEXT,
			executive_approver_id UUID REFERENCES users(user_id),
			executive_approved_at TIMESTAMP,
			executive_comments TEXT,
			released_by UUID REFERENCES users(user_id),
			released_at TIMESTAMP,
			release_reason TEXT,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT valid_scope CHECK (
				(scope_type = 'tenant' AND repository_id IS NULL AND artifact_ids IS NULL) OR
				(scope_type = 'repository' AND repository_id IS NOT NULL AND artifact_ids IS NULL) OR
				(scope_type = 'artifact' AND artifact_ids IS NOT NULL AND array_length(artifact_ids, 1) > 0)
			),
			CONSTRAINT unique_case_number UNIQUE (tenant_id, case_number)
		)`,

		// Legal Hold Audit Trail
		`CREATE TABLE IF NOT EXISTS legal_hold_audit (
			audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			hold_id UUID NOT NULL REFERENCES legal_holds(hold_id) ON DELETE CASCADE,
			action VARCHAR(50) NOT NULL CHECK (action IN (
				'created', 'legal_approved', 'legal_rejected', 'compliance_approved', 'compliance_rejected',
				'executive_approved', 'executive_rejected', 'activated', 'modified', 'released', 
				'expired', 'delete_blocked', 'purge_blocked', 'overwrite_blocked'
			)),
			actor_id UUID NOT NULL REFERENCES users(user_id),
			actor_name VARCHAR(255) NOT NULL,
			actor_role VARCHAR(50),
			timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			details JSONB,
			ip_address VARCHAR(45),
			user_agent TEXT
		)`,

		// Legal Hold Notifications
		`CREATE TABLE IF NOT EXISTS legal_hold_notifications (
			notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			hold_id UUID NOT NULL REFERENCES legal_holds(hold_id) ON DELETE CASCADE,
			notification_type VARCHAR(50) NOT NULL CHECK (notification_type IN (
				'hold_created', 'approval_needed', 'hold_activated', 'hold_expiring', 'hold_released'
			)),
			recipient_id UUID NOT NULL REFERENCES users(user_id),
			recipient_email VARCHAR(255) NOT NULL,
			sent_at TIMESTAMP,
			read_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Legal Hold Affected Artifacts
		`CREATE TABLE IF NOT EXISTS legal_hold_artifacts (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			hold_id UUID NOT NULL REFERENCES legal_holds(hold_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL,
			repository_id UUID,
			artifact_name VARCHAR(500),
			artifact_version VARCHAR(100),
			artifact_checksum VARCHAR(128),
			added_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			CONSTRAINT unique_hold_artifact UNIQUE (hold_id, artifact_id)
		)`,

		// Indexes for Legal Holds
		`CREATE INDEX IF NOT EXISTS idx_legal_holds_tenant ON legal_holds(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_holds_status ON legal_holds(status)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_holds_case_number ON legal_holds(case_number)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_holds_dates ON legal_holds(start_date, end_date)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_holds_repository ON legal_holds(repository_id) WHERE repository_id IS NOT NULL`,

		`CREATE INDEX IF NOT EXISTS idx_legal_hold_audit_hold ON legal_hold_audit(hold_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_audit_action ON legal_hold_audit(action)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_audit_actor ON legal_hold_audit(actor_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_audit_timestamp ON legal_hold_audit(timestamp DESC)`,

		`CREATE INDEX IF NOT EXISTS idx_legal_hold_notifications_hold ON legal_hold_notifications(hold_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_notifications_recipient ON legal_hold_notifications(recipient_id)`,

		`CREATE INDEX IF NOT EXISTS idx_legal_hold_artifacts_hold ON legal_hold_artifacts(hold_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_artifacts_artifact ON legal_hold_artifacts(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_legal_hold_artifacts_tenant ON legal_hold_artifacts(tenant_id)`,

		// Trigger to update legal_holds updated_at timestamp
		`CREATE OR REPLACE FUNCTION update_legal_hold_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS legal_holds_updated_at ON legal_holds;
			CREATE TRIGGER legal_holds_updated_at
			BEFORE UPDATE ON legal_holds
			FOR EACH ROW
			EXECUTE FUNCTION update_legal_hold_timestamp();
		END $$`,

		// Function to check if artifact is under active legal hold
		`CREATE OR REPLACE FUNCTION check_legal_hold(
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
		$$ LANGUAGE plpgsql`,

		// Function to automatically activate holds once all approvals obtained
		`CREATE OR REPLACE FUNCTION activate_approved_holds()
		RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.status = 'pending' AND
			   NEW.legal_approver_id IS NOT NULL AND
			   NEW.compliance_approver_id IS NOT NULL THEN
				NEW.status = 'active';
				INSERT INTO legal_hold_audit (
					hold_id, action, actor_id, actor_name, actor_role, details
				) VALUES (
					NEW.hold_id,
					'activated',
					NEW.compliance_approver_id,
					'System',
					'auto-activation',
					jsonb_build_object(
						'message', 'Hold activated after all approvals received',
						'legal_approver', NEW.legal_approver_id,
						'compliance_approver', NEW.compliance_approver_id
					)
				);
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS auto_activate_legal_hold ON legal_holds;
			CREATE TRIGGER auto_activate_legal_hold
			BEFORE UPDATE ON legal_holds
			FOR EACH ROW
			WHEN (OLD.status = 'pending' AND NEW.status = 'pending')
			EXECUTE FUNCTION activate_approved_holds();
		END $$`,

		// Comments for legal holds tables
		`COMMENT ON TABLE legal_holds IS 'Enterprise legal holds with multi-party approval and CRA compliance'`,
		`COMMENT ON TABLE legal_hold_audit IS 'Immutable audit trail for all legal hold actions'`,
		`COMMENT ON TABLE legal_hold_notifications IS 'Stakeholder notifications for hold lifecycle events'`,
		`COMMENT ON TABLE legal_hold_artifacts IS 'Tracking of specific artifacts under legal hold'`,
		`COMMENT ON COLUMN legal_holds.scope_type IS 'Hold scope: tenant (all artifacts), repository (all in repo), or artifact (specific items)'`,
		`COMMENT ON COLUMN legal_holds.status IS 'pending (awaiting approval), active (enforced), released (completed), expired (time-based end), rejected (denied)'`,
		`COMMENT ON COLUMN legal_hold_audit.action IS 'Type of action performed on the hold'`,

		// ============================================
		// 020: ENTERPRISE DATA ERASURE (GDPR + CRA)
		// ============================================

		// Never drop: erasure requests and certificates are legal records

		// Data Erasure Requests Table
		`CREATE TABLE IF NOT EXISTS data_erasure_requests (
			request_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Request Information
			request_type VARCHAR(50) NOT NULL CHECK (request_type IN ('gdpr_right_to_erasure', 'ccpa_deletion', 'retention_policy', 'manual', 'legal_requirement')),
			data_subject_id VARCHAR(255),
			data_subject_email VARCHAR(255),
			data_subject_name VARCHAR(255),
			
			-- Scope
			scope_type VARCHAR(20) NOT NULL CHECK (scope_type IN ('user', 'artifact', 'repository', 'custom')),
			user_id UUID REFERENCES users(user_id),
			artifact_ids UUID[],
			repository_id UUID,
			custom_filter JSONB,
			
			-- Request Details
			reason TEXT NOT NULL,
			request_source VARCHAR(50) CHECK (request_source IN ('user_portal', 'api', 'admin', 'automated')),
			priority VARCHAR(20) DEFAULT 'normal' CHECK (priority IN ('low', 'normal', 'high', 'urgent')),
			
			-- Workflow Status
			status VARCHAR(50) NOT NULL DEFAULT 'pending_evaluation' CHECK (status IN (
				'pending_evaluation', 'evaluating', 'requires_approval', 'approved', 
				'scheduled', 'executing', 'completed', 'failed', 'cancelled', 'rejected'
			)),
			
			-- Policy Evaluation
			policy_check_passed BOOLEAN,
			policy_check_details JSONB,
			legal_hold_check_passed BOOLEAN,
			legal_hold_details JSONB,
			
			-- Approval Workflow
			requires_approval BOOLEAN DEFAULT true,
			approver_id UUID REFERENCES users(user_id),
			approved_at TIMESTAMP,
			approval_comments TEXT,
			rejected_by UUID REFERENCES users(user_id),
			rejected_at TIMESTAMP,
			rejection_reason TEXT,
			
			-- Execution
			scheduled_execution_date TIMESTAMP,
			executed_at TIMESTAMP,
			executed_by UUID REFERENCES users(user_id),
			execution_method VARCHAR(50),
			
			-- Results
			artifacts_deleted INTEGER DEFAULT 0,
			data_size_deleted BIGINT DEFAULT 0,
			execution_duration_ms BIGINT,
			error_message TEXT,
			
			-- Evidence & Proof
			pre_deletion_hash VARCHAR(128),
			post_deletion_hash VARCHAR(128),
			erasure_certificate_id UUID,
			
			-- Reversibility
			reversible_until TIMESTAMP,
			cancelled_by UUID REFERENCES users(user_id),
			cancelled_at TIMESTAMP,
			cancellation_reason TEXT,
			
			-- Timestamps
			created_by UUID NOT NULL REFERENCES users(user_id),
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			
			-- Metadata
			metadata JSONB,
			
			CONSTRAINT valid_scope CHECK (
				(scope_type = 'user' AND user_id IS NOT NULL) OR
				(scope_type = 'artifact' AND artifact_ids IS NOT NULL AND array_length(artifact_ids, 1) > 0) OR
				(scope_type = 'repository' AND repository_id IS NOT NULL) OR
				(scope_type = 'custom' AND custom_filter IS NOT NULL)
			)
		)`,

		// Erasure Certificates Table (Cryptographic Proof)
		`CREATE TABLE IF NOT EXISTS erasure_certificates (
			certificate_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			request_id UUID NOT NULL REFERENCES data_erasure_requests(request_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Certificate Details
			certificate_number VARCHAR(100) UNIQUE NOT NULL,
			issued_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			issued_by UUID NOT NULL REFERENCES users(user_id),
			
			-- Erasure Evidence
			data_subject_identifier VARCHAR(255),
			artifacts_erased INTEGER NOT NULL,
			total_size_bytes BIGINT NOT NULL,
			erasure_method VARCHAR(100) NOT NULL,
			
			-- Cryptographic Proof
			pre_erasure_merkle_root VARCHAR(128),
			post_erasure_merkle_root VARCHAR(128),
			erasure_proof_hash VARCHAR(128) NOT NULL,
			digital_signature TEXT,
			
			-- Verification
			verified BOOLEAN DEFAULT false,
			verified_at TIMESTAMP,
			verified_by UUID REFERENCES users(user_id),
			verification_notes TEXT,
			
			-- Audit Trail Reference
			audit_log_ids UUID[],
			
			-- Compliance
			gdpr_compliant BOOLEAN DEFAULT true,
			ccpa_compliant BOOLEAN DEFAULT true,
			cra_compliant BOOLEAN DEFAULT true,
			compliance_notes TEXT,
			
			-- Certificate Data
			certificate_data JSONB NOT NULL,
			
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Erasure Audit Trail
		`CREATE TABLE IF NOT EXISTS erasure_audit (
			audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			request_id UUID NOT NULL REFERENCES data_erasure_requests(request_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Action Details
			action VARCHAR(100) NOT NULL CHECK (action IN (
				'request_created', 'evaluation_started', 'evaluation_completed',
				'policy_checked', 'legal_hold_checked', 'approval_requested',
				'approved', 'rejected', 'scheduled', 'execution_started',
				'artifact_deleted', 'execution_completed', 'execution_failed',
				'certificate_issued', 'cancelled', 'verified'
			)),
			
			-- Actor
			actor_id UUID NOT NULL REFERENCES users(user_id),
			actor_name VARCHAR(255) NOT NULL,
			actor_role VARCHAR(50),
			
			-- Details
			timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			details JSONB,
			ip_address VARCHAR(45),
			user_agent TEXT,
			
			-- Affected Resources
			artifact_id UUID,
			artifact_name VARCHAR(500),
			artifact_checksum VARCHAR(128),
			
			-- Evidence
			proof_hash VARCHAR(128),
			
			-- Immutability marker
			immutable BOOLEAN DEFAULT true
		)`,

		// Erasure Notifications
		`CREATE TABLE IF NOT EXISTS erasure_notifications (
			notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			request_id UUID NOT NULL REFERENCES data_erasure_requests(request_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			notification_type VARCHAR(50) NOT NULL CHECK (notification_type IN (
				'request_submitted', 'evaluation_complete', 'approval_needed',
				'approved', 'rejected', 'scheduled', 'executing', 'completed',
				'failed', 'certificate_ready'
			)),
			
			recipient_id UUID REFERENCES users(user_id),
			recipient_email VARCHAR(255) NOT NULL,
			recipient_type VARCHAR(50),
			
			subject VARCHAR(500),
			message TEXT,
			
			sent_at TIMESTAMP,
			read_at TIMESTAMP,
			status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
			
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for Data Erasure Requests
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_tenant ON data_erasure_requests(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_status ON data_erasure_requests(status)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_type ON data_erasure_requests(request_type)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_user ON data_erasure_requests(user_id) WHERE user_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_created_by ON data_erasure_requests(created_by)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_requests_scheduled ON data_erasure_requests(scheduled_execution_date) WHERE scheduled_execution_date IS NOT NULL`,

		// Indexes for Erasure Certificates
		`CREATE INDEX IF NOT EXISTS idx_erasure_certificates_request ON erasure_certificates(request_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_certificates_tenant ON erasure_certificates(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_certificates_number ON erasure_certificates(certificate_number)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_certificates_issued_at ON erasure_certificates(issued_at DESC)`,

		// Indexes for Erasure Audit
		`CREATE INDEX IF NOT EXISTS idx_erasure_audit_request ON erasure_audit(request_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_audit_tenant ON erasure_audit(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_audit_action ON erasure_audit(action)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_audit_timestamp ON erasure_audit(timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_audit_actor ON erasure_audit(actor_id)`,

		// Indexes for Erasure Notifications
		`CREATE INDEX IF NOT EXISTS idx_erasure_notifications_request ON erasure_notifications(request_id)`,
		`CREATE INDEX IF NOT EXISTS idx_erasure_notifications_recipient ON erasure_notifications(recipient_id)`,

		// Trigger to update erasure request timestamp
		`CREATE OR REPLACE FUNCTION update_erasure_request_timestamp()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS erasure_requests_updated_at ON data_erasure_requests;
			CREATE TRIGGER erasure_requests_updated_at
			BEFORE UPDATE ON data_erasure_requests
			FOR EACH ROW
			EXECUTE FUNCTION update_erasure_request_timestamp();
		END $$`,

		// Function to check if erasure can proceed (legal hold check)
		`CREATE OR REPLACE FUNCTION check_erasure_legal_holds(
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
		$$ LANGUAGE plpgsql`,

		// Function to auto-generate certificate number
		`CREATE OR REPLACE FUNCTION generate_erasure_certificate_number()
		RETURNS TRIGGER AS $$
		BEGIN
			IF NEW.certificate_number IS NULL THEN
				NEW.certificate_number := 'ERASE-' || 
					TO_CHAR(CURRENT_TIMESTAMP, 'YYYYMMDD') || '-' ||
					LPAD(nextval('erasure_cert_seq')::TEXT, 6, '0');
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE SEQUENCE IF NOT EXISTS erasure_cert_seq START 1`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS generate_cert_number ON erasure_certificates;
			CREATE TRIGGER generate_cert_number
			BEFORE INSERT ON erasure_certificates
			FOR EACH ROW
			EXECUTE FUNCTION generate_erasure_certificate_number();
		END $$`,

		// View for erasure dashboard metrics
		`CREATE OR REPLACE VIEW erasure_dashboard_metrics AS
		SELECT 
			der.tenant_id,
			COUNT(*) as total_requests,
			COUNT(*) FILTER (WHERE der.status = 'pending_evaluation') as pending_evaluation,
			COUNT(*) FILTER (WHERE der.status = 'requires_approval') as awaiting_approval,
			COUNT(*) FILTER (WHERE der.status = 'scheduled') as scheduled,
			COUNT(*) FILTER (WHERE der.status = 'executing') as executing,
			COUNT(*) FILTER (WHERE der.status = 'completed') as completed,
			COUNT(*) FILTER (WHERE der.status = 'failed') as failed,
			COUNT(*) FILTER (WHERE der.status = 'rejected') as rejected,
			COUNT(*) FILTER (WHERE der.status = 'cancelled') as cancelled,
			SUM(der.artifacts_deleted) FILTER (WHERE der.status = 'completed') as total_artifacts_deleted,
			SUM(der.data_size_deleted) FILTER (WHERE der.status = 'completed') as total_data_deleted_bytes,
			COUNT(DISTINCT ec.certificate_id) as certificates_issued,
			ROUND(
				(COUNT(*) FILTER (WHERE der.status = 'completed')::NUMERIC / 
				 NULLIF(COUNT(*) FILTER (WHERE der.status IN ('completed', 'failed'))::NUMERIC, 0) * 100), 2
			) as success_rate_percent,
			AVG(der.execution_duration_ms) FILTER (WHERE der.status = 'completed') as avg_execution_time_ms
		FROM data_erasure_requests der
		LEFT JOIN erasure_certificates ec ON der.erasure_certificate_id = ec.certificate_id
		GROUP BY der.tenant_id`,

		// Comments
		`COMMENT ON TABLE data_erasure_requests IS 'GDPR/CCPA data erasure requests with controlled workflow and cryptographic proof'`,
		`COMMENT ON TABLE erasure_certificates IS 'Cryptographic certificates proving data erasure with hash verification'`,
		`COMMENT ON TABLE erasure_audit IS 'Immutable audit trail for all erasure actions'`,
		`COMMENT ON TABLE erasure_notifications IS 'Stakeholder notifications for erasure lifecycle events'`,
		`COMMENT ON COLUMN data_erasure_requests.status IS 'Lifecycle: pending_evaluation → evaluating → requires_approval → approved → scheduled → executing → completed/failed'`,
		`COMMENT ON COLUMN erasure_certificates.erasure_proof_hash IS 'SHA-256 hash proving data was erased (merkle root comparison)'`,
		`COMMENT ON VIEW erasure_dashboard_metrics IS 'Real-time metrics for data erasure operations'`,

		// =====================================================
		// Migration 025: Tamper-Evident Audit Logging System
		// =====================================================

		// Never drop: audit_events is an append-only audit trail

		// Create audit_events table with tamper-evident design
		`CREATE TABLE IF NOT EXISTS audit_events (
			id UUID PRIMARY KEY,
			timestamp TIMESTAMP NOT NULL,
			tenant_id UUID NOT NULL,
			event_type VARCHAR(100) NOT NULL,
			severity VARCHAR(20) NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
			actor JSONB NOT NULL,
			resource JSONB NOT NULL,
			action VARCHAR(200) NOT NULL,
			result VARCHAR(50) NOT NULL,
			details JSONB,
			ip_address INET,
			user_agent TEXT,
			previous_hash VARCHAR(64) NOT NULL,
			event_hash VARCHAR(64) NOT NULL,
			signature VARCHAR(128),
			CONSTRAINT fk_audit_tenant FOREIGN KEY (tenant_id) 
				REFERENCES tenants(tenant_id) ON DELETE CASCADE
		)`,

		// Indexes for performance and common queries
		`CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON audit_events(tenant_id, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type, timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit_events(severity, timestamp DESC) WHERE severity IN ('error', 'critical')`,
		`CREATE INDEX IF NOT EXISTS idx_audit_result ON audit_events(result, timestamp DESC) WHERE result IN ('failure', 'error', 'denied')`,
		`CREATE INDEX IF NOT EXISTS idx_audit_actor_user ON audit_events((actor->>'user_id'), timestamp DESC) WHERE actor->>'user_id' IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_audit_resource_type ON audit_events((resource->>'type'), timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_resource_id ON audit_events((resource->>'id'), timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_details_gin ON audit_events USING GIN (details)`,

		// Function to validate hash chain integrity
		`CREATE OR REPLACE FUNCTION validate_audit_chain(
			p_tenant_id UUID,
			p_start_time TIMESTAMP,
			p_end_time TIMESTAMP
		)
		RETURNS TABLE (
			is_valid BOOLEAN,
			total_events INTEGER,
			broken_chains INTEGER,
			first_break_event UUID
		) AS $$
		DECLARE
			v_count INTEGER := 0;
			v_breaks INTEGER := 0;
			v_first_break UUID := NULL;
			v_prev_hash VARCHAR(64) := NULL;
			v_event RECORD;
		BEGIN
			FOR v_event IN
				SELECT id, previous_hash, event_hash
				FROM audit_events
				WHERE tenant_id = p_tenant_id
				  AND timestamp >= p_start_time
				  AND timestamp <= p_end_time
				ORDER BY timestamp ASC, id ASC
			LOOP
				v_count := v_count + 1;
				
				IF v_count > 1 THEN
					IF v_event.previous_hash != v_prev_hash THEN
						v_breaks := v_breaks + 1;
						IF v_first_break IS NULL THEN
							v_first_break := v_event.id;
						END IF;
					END IF;
				END IF;
				
				v_prev_hash := v_event.event_hash;
			END LOOP;
			
			RETURN QUERY SELECT 
				(v_breaks = 0) AS is_valid,
				v_count AS total_events,
				v_breaks AS broken_chains,
				v_first_break AS first_break_event;
		END;
		$$ LANGUAGE plpgsql`,

		// Function to get audit statistics for a tenant
		`CREATE OR REPLACE FUNCTION get_audit_statistics(
			p_tenant_id UUID,
			p_days INTEGER DEFAULT 30
		)
		RETURNS TABLE (
			total_events BIGINT,
			events_by_type JSONB,
			events_by_severity JSONB,
			security_events BIGINT,
			failed_events BIGINT,
			unique_users BIGINT,
			chain_valid BOOLEAN
		) AS $$
		DECLARE
			v_start_time TIMESTAMP := NOW() - (p_days || ' days')::INTERVAL;
			v_chain_result RECORD;
		BEGIN
			SELECT * INTO v_chain_result
			FROM validate_audit_chain(p_tenant_id, v_start_time, NOW());
			
			RETURN QUERY
			SELECT
				COUNT(*)::BIGINT AS total_events,
				jsonb_object_agg(event_type, cnt) AS events_by_type,
				jsonb_object_agg(severity, sev_cnt) AS events_by_severity,
				COUNT(*) FILTER (WHERE event_type LIKE 'security.%')::BIGINT AS security_events,
				COUNT(*) FILTER (WHERE result IN ('failure', 'error', 'denied'))::BIGINT AS failed_events,
				COUNT(DISTINCT (actor->>'user_id'))::BIGINT AS unique_users,
				v_chain_result.is_valid AS chain_valid
			FROM (
				SELECT 
					event_type,
					severity,
					result,
					actor,
					COUNT(*) AS cnt,
					COUNT(*) AS sev_cnt
				FROM audit_events
				WHERE tenant_id = p_tenant_id
				  AND timestamp >= v_start_time
				GROUP BY event_type, severity, result, actor
			) stats;
		END;
		$$ LANGUAGE plpgsql`,

		// View for recent security events
		`CREATE OR REPLACE VIEW recent_security_events AS
		SELECT 
			id,
			timestamp,
			tenant_id,
			event_type,
			severity,
			actor->>'username' AS username,
			action,
			result,
			ip_address,
			details
		FROM audit_events
		WHERE event_type LIKE 'security.%'
		   OR severity IN ('error', 'critical')
		   OR result IN ('failure', 'error', 'denied')
		ORDER BY timestamp DESC
		LIMIT 1000`,

		// View for admin activity tracking
		`CREATE OR REPLACE VIEW admin_activity AS
		SELECT 
			id,
			timestamp,
			tenant_id,
			event_type,
			actor->>'username' AS admin_username,
			actor->>'user_id' AS admin_user_id,
			action,
			resource->>'type' AS resource_type,
			resource->>'id' AS resource_id,
			resource->>'name' AS resource_name,
			details,
			ip_address
		FROM audit_events
		WHERE event_type LIKE 'admin.%'
		ORDER BY timestamp DESC`,

		// View for policy decisions
		`CREATE OR REPLACE VIEW policy_decisions AS
		SELECT 
			id,
			timestamp,
			tenant_id,
			event_type,
			actor->>'username' AS username,
			action,
			resource->>'type' AS resource_type,
			result,
			details->>'policy_name' AS policy_name,
			details->>'decision' AS decision,
			ip_address
		FROM audit_events
		WHERE event_type IN ('policy.evaluated', 'policy.violation', 'policy.enforced', 'access.denied', 'access.granted')
		ORDER BY timestamp DESC`,

		// Comments
		`COMMENT ON TABLE audit_events IS 'Tamper-evident, append-only audit log with hash chaining for CRA compliance. RETENTION: Must be retained for minimum 7 years per CRA requirements.'`,
		`COMMENT ON COLUMN audit_events.previous_hash IS 'SHA-256 hash of previous event for tamper detection (genesis for first event)'`,
		`COMMENT ON COLUMN audit_events.event_hash IS 'SHA-256 hash of this event content'`,
		`COMMENT ON COLUMN audit_events.signature IS 'HMAC signature for additional integrity verification'`,
		`COMMENT ON COLUMN audit_events.actor IS 'JSON: {user_id, username, type, service_name}'`,
		`COMMENT ON COLUMN audit_events.resource IS 'JSON: {type, id, name}'`,

		// =====================================================
		// Migration 026: Audit Log Batch Signing and WORM Support
		// =====================================================

		// Table to store signed batches of audit logs
		`CREATE TABLE IF NOT EXISTS audit_log_batches (
			id UUID PRIMARY KEY,
			tenant_id UUID NOT NULL,
			start_time TIMESTAMP NOT NULL,
			end_time TIMESTAMP NOT NULL,
			event_count INTEGER NOT NULL,
			event_ids JSONB NOT NULL,
			merkle_root VARCHAR(64) NOT NULL,
			batch_hash VARCHAR(64) NOT NULL,
			signature VARCHAR(128) NOT NULL,
			signed_at TIMESTAMP NOT NULL,
			signed_by VARCHAR(100) NOT NULL,
			worm_sealed BOOLEAN NOT NULL DEFAULT FALSE,
			worm_path TEXT,
			archive_path TEXT,
			CONSTRAINT fk_batch_tenant FOREIGN KEY (tenant_id) 
				REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			CONSTRAINT check_time_range CHECK (end_time > start_time)
		)`,

		// Indexes
		`CREATE INDEX IF NOT EXISTS idx_batch_tenant_time ON audit_log_batches(tenant_id, start_time DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_batch_signed_at ON audit_log_batches(signed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_batch_worm_sealed ON audit_log_batches(worm_sealed, signed_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_batch_event_ids_gin ON audit_log_batches USING GIN (event_ids)`,

		// Function to auto-create daily batches for all tenants
		`CREATE OR REPLACE FUNCTION create_daily_audit_batches(
			p_date DATE DEFAULT CURRENT_DATE - INTERVAL '1 day'
		)
		RETURNS TABLE (
			tenant_id UUID,
			batch_id UUID,
			event_count INTEGER,
			status TEXT
		) AS $$
		DECLARE
			v_tenant RECORD;
			v_start_time TIMESTAMP;
			v_end_time TIMESTAMP;
			v_batch_id UUID;
			v_count INTEGER;
		BEGIN
			v_start_time := p_date::TIMESTAMP;
			v_end_time := (p_date + INTERVAL '1 day')::TIMESTAMP;
			
			FOR v_tenant IN
				SELECT DISTINCT ae.tenant_id
				FROM audit_events ae
				WHERE ae.timestamp >= v_start_time
				  AND ae.timestamp < v_end_time
			LOOP
				BEGIN
					SELECT COUNT(*) INTO v_count
					FROM audit_events
					WHERE audit_events.tenant_id = v_tenant.tenant_id
					  AND timestamp >= v_start_time
					  AND timestamp < v_end_time;
					
					IF v_count > 0 THEN
						v_batch_id := gen_random_uuid();
						
						RETURN QUERY SELECT 
							v_tenant.tenant_id,
							v_batch_id,
							v_count,
							'pending'::TEXT;
					END IF;
				EXCEPTION WHEN OTHERS THEN
					RETURN QUERY SELECT 
						v_tenant.tenant_id,
						NULL::UUID,
						0,
						'error: ' || SQLERRM;
				END;
			END LOOP;
		END;
		$$ LANGUAGE plpgsql`,

		// Function to get batch status and verification
		`CREATE OR REPLACE FUNCTION get_batch_info(p_batch_id UUID)
		RETURNS TABLE (
			batch_id UUID,
			tenant_id UUID,
			start_time TIMESTAMP,
			end_time TIMESTAMP,
			event_count INTEGER,
			merkle_root VARCHAR(64),
			batch_hash VARCHAR(64),
			signature VARCHAR(128),
			signed_at TIMESTAMP,
			signed_by VARCHAR(100),
			worm_sealed BOOLEAN,
			worm_path TEXT,
			archive_path TEXT,
			age_days INTEGER
		) AS $$
		BEGIN
			RETURN QUERY
			SELECT 
				b.id AS batch_id,
				b.tenant_id,
				b.start_time,
				b.end_time,
				b.event_count,
				b.merkle_root,
				b.batch_hash,
				b.signature,
				b.signed_at,
				b.signed_by,
				b.worm_sealed,
				b.worm_path,
				b.archive_path,
				EXTRACT(DAY FROM (NOW() - b.signed_at))::INTEGER AS age_days
			FROM audit_log_batches b
			WHERE b.id = p_batch_id;
		END;
		$$ LANGUAGE plpgsql`,

		// View for batch monitoring
		`CREATE OR REPLACE VIEW audit_batch_status AS
		SELECT 
			b.id,
			b.tenant_id,
			b.start_time,
			b.end_time,
			b.event_count,
			b.signed_at,
			b.signed_by,
			b.worm_sealed,
			EXTRACT(DAY FROM (NOW() - b.signed_at))::INTEGER AS age_days,
			CASE 
				WHEN b.worm_sealed THEN 'sealed'
				WHEN EXTRACT(DAY FROM (NOW() - b.signed_at)) > 30 THEN 'pending_seal'
				ELSE 'active'
			END AS status
		FROM audit_log_batches b
		ORDER BY b.signed_at DESC`,

		// Trigger to prevent modification of sealed batches
		`CREATE OR REPLACE FUNCTION prevent_sealed_batch_modification()
		RETURNS TRIGGER AS $$
		BEGIN
			IF OLD.worm_sealed = true THEN
				RAISE EXCEPTION 'Cannot modify or delete WORM-sealed audit batch';
			END IF;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_prevent_sealed_batch_update ON audit_log_batches;
			CREATE TRIGGER trigger_prevent_sealed_batch_update
				BEFORE UPDATE ON audit_log_batches
				FOR EACH ROW
				WHEN (OLD.worm_sealed = true)
				EXECUTE FUNCTION prevent_sealed_batch_modification();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_prevent_sealed_batch_delete ON audit_log_batches;
			CREATE TRIGGER trigger_prevent_sealed_batch_delete
				BEFORE DELETE ON audit_log_batches
				FOR EACH ROW
				WHEN (OLD.worm_sealed = true)
				EXECUTE FUNCTION prevent_sealed_batch_modification();
		END $$`,

		// Comments
		`COMMENT ON TABLE audit_log_batches IS 'Signed batches of audit events for long-term retention and WORM storage'`,
		`COMMENT ON COLUMN audit_log_batches.merkle_root IS 'Merkle tree root hash of all event hashes in batch'`,
		`COMMENT ON COLUMN audit_log_batches.batch_hash IS 'SHA-256 hash of batch metadata'`,
		`COMMENT ON COLUMN audit_log_batches.signature IS 'Cryptographic signature of batch for integrity verification'`,
		`COMMENT ON COLUMN audit_log_batches.worm_sealed IS 'Whether batch has been sealed to WORM storage (immutable)'`,
		`COMMENT ON COLUMN audit_log_batches.worm_path IS 'Location in WORM storage (e.g., S3 Object Lock bucket path)'`,

		// =====================================================
		// Migration 027: OPA Policy Editor with Version Control, Approval Workflow, and CRA Compliance
		// =====================================================

		// 1. OPA Policy Versions Table (Complete History)
		`CREATE TABLE IF NOT EXISTS opa_policy_versions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_name VARCHAR(255) NOT NULL,
			version INT NOT NULL,
			rego_code TEXT NOT NULL,
			description TEXT,
			policy_type VARCHAR(50) NOT NULL,
			change_justification TEXT NOT NULL,
			change_summary TEXT,
			breaking_change BOOLEAN DEFAULT FALSE,
			status VARCHAR(50) NOT NULL DEFAULT 'draft',
			activation_date TIMESTAMP WITH TIME ZONE,
			deprecation_date TIMESTAMP WITH TIME ZONE,
			created_by UUID NOT NULL REFERENCES users(user_id),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			approved_by UUID REFERENCES users(user_id),
			approved_at TIMESTAMP WITH TIME ZONE,
			approval_comments TEXT,
			tags TEXT[],
			metadata JSONB DEFAULT '{}',
			UNIQUE(tenant_id, policy_name, version)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_policy_versions_tenant ON opa_policy_versions(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_versions_policy_name ON opa_policy_versions(policy_name)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_versions_status ON opa_policy_versions(status)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_versions_active ON opa_policy_versions(tenant_id, policy_name, status) WHERE status = 'active'`,
		`CREATE INDEX IF NOT EXISTS idx_policy_versions_created_at ON opa_policy_versions(created_at)`,

		`COMMENT ON TABLE opa_policy_versions IS 'Complete version history of all OPA policies'`,
		`COMMENT ON COLUMN opa_policy_versions.change_justification IS 'Required business/security justification for policy change'`,
		`COMMENT ON COLUMN opa_policy_versions.breaking_change IS 'Indicates if this version may break existing workflows'`,

		// 2. Policy Approval Workflows
		`CREATE TABLE IF NOT EXISTS policy_approval_workflows (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_version_id UUID NOT NULL REFERENCES opa_policy_versions(id) ON DELETE CASCADE,
			workflow_status VARCHAR(50) NOT NULL DEFAULT 'pending',
			required_approvers INT NOT NULL DEFAULT 1,
			current_approvals INT NOT NULL DEFAULT 0,
			risk_level VARCHAR(20) NOT NULL,
			impact_scope TEXT,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			completed_at TIMESTAMP WITH TIME ZONE,
			expires_at TIMESTAMP WITH TIME ZONE,
			metadata JSONB DEFAULT '{}'
		)`,

		`CREATE INDEX IF NOT EXISTS idx_approval_workflows_tenant ON policy_approval_workflows(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_approval_workflows_policy_version ON policy_approval_workflows(policy_version_id)`,
		`CREATE INDEX IF NOT EXISTS idx_approval_workflows_status ON policy_approval_workflows(workflow_status)`,
		`CREATE INDEX IF NOT EXISTS idx_approval_workflows_pending ON policy_approval_workflows(tenant_id, workflow_status) WHERE workflow_status = 'pending'`,

		`COMMENT ON TABLE policy_approval_workflows IS 'Approval workflow tracking for policy changes'`,
		`COMMENT ON COLUMN policy_approval_workflows.impact_scope IS 'JSON array of impacted resources/users'`,

		// 3. Policy Approval Actions
		`CREATE TABLE IF NOT EXISTS policy_approval_actions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			workflow_id UUID NOT NULL REFERENCES policy_approval_workflows(id) ON DELETE CASCADE,
			approver_id UUID NOT NULL REFERENCES users(user_id),
			approver_role VARCHAR(100),
			action VARCHAR(20) NOT NULL,
			comments TEXT,
			reviewed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			ip_address INET,
			user_agent TEXT,
			UNIQUE(workflow_id, approver_id)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_approval_actions_workflow ON policy_approval_actions(workflow_id)`,
		`CREATE INDEX IF NOT EXISTS idx_approval_actions_approver ON policy_approval_actions(approver_id)`,

		`COMMENT ON TABLE policy_approval_actions IS 'Individual approver decisions for policy changes'`,

		// 4. Policy Simulation Results
		`CREATE TABLE IF NOT EXISTS policy_simulation_results (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_version_id UUID NOT NULL REFERENCES opa_policy_versions(id) ON DELETE CASCADE,
			simulated_by UUID NOT NULL REFERENCES users(user_id),
			simulated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			test_input JSONB NOT NULL,
			test_description TEXT,
			decision_result JSONB NOT NULL,
			execution_time_ms NUMERIC(10, 2),
			error_message TEXT,
			current_policy_result JSONB,
			decision_changed BOOLEAN,
			metadata JSONB DEFAULT '{}'
		)`,

		`CREATE INDEX IF NOT EXISTS idx_simulation_results_tenant ON policy_simulation_results(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_simulation_results_policy_version ON policy_simulation_results(policy_version_id)`,
		`CREATE INDEX IF NOT EXISTS idx_simulation_results_simulated_at ON policy_simulation_results(simulated_at)`,

		`COMMENT ON TABLE policy_simulation_results IS 'Results from policy simulation tests before activation'`,
		`COMMENT ON COLUMN policy_simulation_results.decision_changed IS 'Whether simulation result differs from current active policy'`,

		// 5. Policy Impact Analysis
		`CREATE TABLE IF NOT EXISTS policy_impact_analysis (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_version_id UUID NOT NULL REFERENCES opa_policy_versions(id) ON DELETE CASCADE,
			analyzed_by UUID REFERENCES users(user_id),
			analyzed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			analysis_type VARCHAR(50) NOT NULL,
			affected_users_count INT DEFAULT 0,
			affected_resources_count INT DEFAULT 0,
			affected_repositories_count INT DEFAULT 0,
			impacted_entities JSONB,
			permission_changes JSONB,
			risk_score NUMERIC(5, 2),
			risk_factors TEXT[],
			recommendations TEXT[],
			rollback_plan TEXT,
			metadata JSONB DEFAULT '{}'
		)`,

		`CREATE INDEX IF NOT EXISTS idx_impact_analysis_tenant ON policy_impact_analysis(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_impact_analysis_policy_version ON policy_impact_analysis(policy_version_id)`,
		`CREATE INDEX IF NOT EXISTS idx_impact_analysis_risk ON policy_impact_analysis(risk_score DESC)`,

		`COMMENT ON TABLE policy_impact_analysis IS 'Impact analysis for policy changes to assess blast radius'`,
		`COMMENT ON COLUMN policy_impact_analysis.risk_score IS 'Calculated risk score from 0 (no impact) to 100 (critical impact)'`,

		// 6. Active Policy Pointer (Single Source of Truth)
		`CREATE TABLE IF NOT EXISTS opa_policies_active (
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_name VARCHAR(255) NOT NULL,
			active_version_id UUID NOT NULL REFERENCES opa_policy_versions(id),
			activated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			activated_by UUID NOT NULL REFERENCES users(user_id),
			previous_version_id UUID REFERENCES opa_policy_versions(id),
			rollback_count INT DEFAULT 0,
			PRIMARY KEY (tenant_id, policy_name)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_active_policies_tenant ON opa_policies_active(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_active_policies_version ON opa_policies_active(active_version_id)`,

		`COMMENT ON TABLE opa_policies_active IS 'Single source of truth - currently active policy version per tenant'`,

		// 7. Policy Change Audit Trail
		`CREATE TABLE IF NOT EXISTS policy_change_audit (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			policy_name VARCHAR(255) NOT NULL,
			change_type VARCHAR(50) NOT NULL,
			from_version INT,
			to_version INT,
			from_version_id UUID REFERENCES opa_policy_versions(id),
			to_version_id UUID REFERENCES opa_policy_versions(id),
			changed_by UUID NOT NULL REFERENCES users(user_id),
			changed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			justification TEXT NOT NULL,
			approval_workflow_id UUID REFERENCES policy_approval_workflows(id),
			ip_address INET,
			user_agent TEXT,
			previous_hash VARCHAR(64),
			change_hash VARCHAR(64),
			metadata JSONB DEFAULT '{}'
		)`,

		`CREATE INDEX IF NOT EXISTS idx_policy_change_audit_tenant ON policy_change_audit(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_change_audit_policy_name ON policy_change_audit(policy_name)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_change_audit_changed_at ON policy_change_audit(changed_at)`,
		`CREATE INDEX IF NOT EXISTS idx_policy_change_audit_type ON policy_change_audit(change_type)`,

		`COMMENT ON TABLE policy_change_audit IS 'Immutable audit trail of all policy changes for compliance'`,

		// 8. Function: Get Active Policy
		`CREATE OR REPLACE FUNCTION get_active_policy(
			p_tenant_id UUID,
			p_policy_name VARCHAR
		) RETURNS TABLE (
			policy_version_id UUID,
			version INT,
			rego_code TEXT,
			description TEXT,
			policy_type VARCHAR,
			activated_at TIMESTAMP WITH TIME ZONE
		) AS $$
		BEGIN
			RETURN QUERY
			SELECT 
				pv.id,
				pv.version,
				pv.rego_code,
				pv.description,
				pv.policy_type,
				pa.activated_at
			FROM opa_policies_active pa
			JOIN opa_policy_versions pv ON pa.active_version_id = pv.id
			WHERE pa.tenant_id = p_tenant_id
			  AND pa.policy_name = p_policy_name;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION get_active_policy IS 'Retrieve currently active policy version for a tenant'`,

		// 9. Function: Activate Policy Version
		`CREATE OR REPLACE FUNCTION activate_policy_version(
			p_tenant_id UUID,
			p_policy_name VARCHAR,
			p_version_id UUID,
			p_activated_by UUID
		) RETURNS BOOLEAN AS $$
		DECLARE
			v_current_active_id UUID;
			v_version_num INT;
		BEGIN
			SELECT version INTO v_version_num
			FROM opa_policy_versions
			WHERE id = p_version_id
			  AND tenant_id = p_tenant_id
			  AND policy_name = p_policy_name
			  AND status IN ('approved', 'active');
			
			IF NOT FOUND THEN
				RAISE EXCEPTION 'Policy version not found or not approved';
			END IF;
			
			SELECT active_version_id INTO v_current_active_id
			FROM opa_policies_active
			WHERE tenant_id = p_tenant_id
			  AND policy_name = p_policy_name;
			
			IF v_current_active_id IS NOT NULL THEN
				UPDATE opa_policy_versions
				SET status = 'deprecated',
					deprecation_date = NOW()
				WHERE id = v_current_active_id;
			END IF;
			
			UPDATE opa_policy_versions
			SET status = 'active',
				activation_date = NOW()
			WHERE id = p_version_id;
			
			INSERT INTO opa_policies_active (
				tenant_id, policy_name, active_version_id, activated_by, previous_version_id
			) VALUES (
				p_tenant_id, p_policy_name, p_version_id, p_activated_by, v_current_active_id
			)
			ON CONFLICT (tenant_id, policy_name) DO UPDATE
			SET active_version_id = p_version_id,
				activated_at = NOW(),
				activated_by = p_activated_by,
				previous_version_id = opa_policies_active.active_version_id,
				rollback_count = 0;
			
			RETURN TRUE;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION activate_policy_version IS 'Atomically activate a policy version and deprecate previous'`,

		// 10. Function: Rollback Policy
		`CREATE OR REPLACE FUNCTION rollback_policy(
			p_tenant_id UUID,
			p_policy_name VARCHAR,
			p_rolled_back_by UUID
		) RETURNS UUID AS $$
		DECLARE
			v_previous_version_id UUID;
			v_current_version_id UUID;
		BEGIN
			SELECT active_version_id, previous_version_id
			INTO v_current_version_id, v_previous_version_id
			FROM opa_policies_active
			WHERE tenant_id = p_tenant_id
			  AND policy_name = p_policy_name;
			
			IF v_previous_version_id IS NULL THEN
				RAISE EXCEPTION 'No previous version available for rollback';
			END IF;
			
			PERFORM activate_policy_version(
				p_tenant_id,
				p_policy_name,
				v_previous_version_id,
				p_rolled_back_by
			);
			
			UPDATE opa_policies_active
			SET rollback_count = rollback_count + 1
			WHERE tenant_id = p_tenant_id
			  AND policy_name = p_policy_name;
			
			RETURN v_previous_version_id;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION rollback_policy IS 'Rollback to previous policy version'`,

		// 11. View: Policy Version History
		`CREATE OR REPLACE VIEW policy_version_history AS
		SELECT 
			pv.id,
			pv.tenant_id,
			pv.policy_name,
			pv.version,
			pv.description,
			pv.policy_type,
			pv.status,
			pv.change_justification,
			pv.breaking_change,
			pv.created_by,
			u.username AS created_by_username,
			pv.created_at,
			pv.approved_by,
			approver.username AS approved_by_username,
			pv.approved_at,
			pv.activation_date,
			pv.deprecation_date,
			CASE 
				WHEN pa.active_version_id = pv.id THEN TRUE 
				ELSE FALSE 
			END AS is_active,
			pv.tags,
			pv.metadata
		FROM opa_policy_versions pv
		LEFT JOIN users u ON pv.created_by = u.user_id
		LEFT JOIN users approver ON pv.approved_by = approver.user_id
		LEFT JOIN opa_policies_active pa ON pa.active_version_id = pv.id 
			AND pa.tenant_id = pv.tenant_id
			AND pa.policy_name = pv.policy_name
		ORDER BY pv.tenant_id, pv.policy_name, pv.version DESC`,

		`COMMENT ON VIEW policy_version_history IS 'Complete version history with user information'`,

		// 12. View: Pending Approvals
		`CREATE OR REPLACE VIEW pending_policy_approvals AS
		SELECT 
			w.id AS workflow_id,
			w.tenant_id,
			pv.policy_name,
			pv.version,
			pv.description,
			pv.change_justification,
			pv.created_by,
			u.username AS created_by_username,
			w.workflow_status,
			w.risk_level,
			w.required_approvers,
			w.current_approvals,
			w.created_at,
			w.expires_at,
			COALESCE(
				JSON_AGG(
					JSON_BUILD_OBJECT(
						'approver_id', aa.approver_id,
						'approver_username', approver.username,
						'action', aa.action,
						'comments', aa.comments,
						'reviewed_at', aa.reviewed_at
					) ORDER BY aa.reviewed_at
				) FILTER (WHERE aa.id IS NOT NULL),
				'[]'::json
			) AS approval_actions
		FROM policy_approval_workflows w
		JOIN opa_policy_versions pv ON w.policy_version_id = pv.id
		JOIN users u ON pv.created_by = u.user_id
		LEFT JOIN policy_approval_actions aa ON w.id = aa.workflow_id
		LEFT JOIN users approver ON aa.approver_id = approver.user_id
		WHERE w.workflow_status = 'pending'
		GROUP BY w.id, w.tenant_id, pv.policy_name, pv.version, pv.description, 
				 pv.change_justification, pv.created_by, u.username, w.workflow_status,
				 w.risk_level, w.required_approvers, w.current_approvals, w.created_at, w.expires_at`,

		`COMMENT ON VIEW pending_policy_approvals IS 'All pending policy approvals with approval actions'`,

		// =====================================================
		// Migration 028: Automation Scheduler for Compliance at Scale
		// =====================================================

		// 1. Scheduled Jobs Table
		`CREATE TABLE IF NOT EXISTS scheduled_jobs (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			job_name VARCHAR(255) NOT NULL,
			job_type VARCHAR(50) NOT NULL,
			description TEXT,
			cron_expression VARCHAR(100) NOT NULL,
			timezone VARCHAR(50) DEFAULT 'UTC',
			enabled BOOLEAN DEFAULT TRUE,
			job_config JSONB DEFAULT '{}',
			timeout_seconds INT DEFAULT 3600,
			max_retries INT DEFAULT 3,
			retry_backoff_seconds INT DEFAULT 60,
			idempotency_key_pattern VARCHAR(255),
			idempotent BOOLEAN DEFAULT TRUE,
			concurrent_execution_allowed BOOLEAN DEFAULT FALSE,
			priority INT DEFAULT 5,
			alert_on_failure BOOLEAN DEFAULT TRUE,
			alert_channels TEXT[],
			alert_recipients JSONB DEFAULT '[]',
			created_by UUID NOT NULL REFERENCES users(user_id),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			last_run_at TIMESTAMP WITH TIME ZONE,
			next_run_at TIMESTAMP WITH TIME ZONE,
			config_hash VARCHAR(64),
			signed_by UUID REFERENCES users(user_id),
			signature TEXT,
			signed_at TIMESTAMP WITH TIME ZONE,
			metadata JSONB DEFAULT '{}',
			UNIQUE(tenant_id, job_name)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_tenant ON scheduled_jobs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_type ON scheduled_jobs(job_type)`,
		`CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_enabled ON scheduled_jobs(enabled) WHERE enabled = TRUE`,
		`CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_next_run ON scheduled_jobs(next_run_at) WHERE enabled = TRUE`,
		`CREATE INDEX IF NOT EXISTS idx_scheduled_jobs_priority ON scheduled_jobs(priority, next_run_at)`,

		`COMMENT ON TABLE scheduled_jobs IS 'Automated compliance jobs with signed execution and retry logic'`,
		`COMMENT ON COLUMN scheduled_jobs.job_type IS 'Type of compliance job to execute'`,
		`COMMENT ON COLUMN scheduled_jobs.idempotent IS 'Whether job can be safely re-executed without side effects'`,
		`COMMENT ON COLUMN scheduled_jobs.signature IS 'Digital signature for tamper-evident job configuration'`,

		// 2. Job Executions Table
		`CREATE TABLE IF NOT EXISTS job_executions (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			job_id UUID NOT NULL REFERENCES scheduled_jobs(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			execution_number BIGSERIAL,
			execution_type VARCHAR(50) NOT NULL,
			idempotency_key VARCHAR(255) NOT NULL,
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			started_at TIMESTAMP WITH TIME ZONE,
			completed_at TIMESTAMP WITH TIME ZONE,
			duration_seconds NUMERIC(10, 2),
			items_processed INT DEFAULT 0,
			items_succeeded INT DEFAULT 0,
			items_failed INT DEFAULT 0,
			items_skipped INT DEFAULT 0,
			result_summary JSONB DEFAULT '{}',
			detailed_results JSONB DEFAULT '{}',
			error_message TEXT,
			error_stack TEXT,
			error_code VARCHAR(50),
			retry_count INT DEFAULT 0,
			max_retries INT DEFAULT 3,
			retry_after TIMESTAMP WITH TIME ZONE,
			parent_execution_id UUID REFERENCES job_executions(id),
			cpu_usage_percent NUMERIC(5, 2),
			memory_usage_mb NUMERIC(10, 2),
			disk_io_mb NUMERIC(10, 2),
			executor_node VARCHAR(255),
			executor_version VARCHAR(50),
			execution_config JSONB DEFAULT '{}',
			execution_hash VARCHAR(64),
			signed_by UUID REFERENCES users(user_id),
			signature TEXT,
			signed_at TIMESTAMP WITH TIME ZONE,
			triggered_by UUID REFERENCES users(user_id),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			metadata JSONB DEFAULT '{}',
			UNIQUE(job_id, idempotency_key)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_job_executions_job ON job_executions(job_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_tenant ON job_executions(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_status ON job_executions(status, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_idempotency ON job_executions(idempotency_key)`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_retry ON job_executions(parent_execution_id) WHERE parent_execution_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_failed ON job_executions(job_id, status) WHERE status = 'failed'`,
		`CREATE INDEX IF NOT EXISTS idx_job_executions_running ON job_executions(status, started_at) WHERE status = 'running'`,

		`COMMENT ON TABLE job_executions IS 'Complete execution history with idempotency and retry tracking'`,
		`COMMENT ON COLUMN job_executions.idempotency_key IS 'Ensures jobs are not executed twice with same parameters'`,
		`COMMENT ON COLUMN job_executions.execution_hash IS 'Tamper-evident hash of execution results'`,

		// 3. Job Alerts Table
		`CREATE TABLE IF NOT EXISTS job_alerts (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			execution_id UUID NOT NULL REFERENCES job_executions(id) ON DELETE CASCADE,
			job_id UUID NOT NULL REFERENCES scheduled_jobs(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			alert_type VARCHAR(50) NOT NULL,
			severity VARCHAR(20) NOT NULL,
			alert_title VARCHAR(255) NOT NULL,
			alert_message TEXT NOT NULL,
			failure_reason TEXT,
			error_details JSONB DEFAULT '{}',
			affected_items JSONB DEFAULT '[]',
			recommended_actions TEXT[],
			notification_channels TEXT[],
			notification_status JSONB DEFAULT '{}',
			notification_sent_at TIMESTAMP WITH TIME ZONE,
			notification_attempts INT DEFAULT 0,
			incident_id VARCHAR(100),
			acknowledged BOOLEAN DEFAULT FALSE,
			acknowledged_by UUID REFERENCES users(user_id),
			acknowledged_at TIMESTAMP WITH TIME ZONE,
			resolution_status VARCHAR(50) DEFAULT 'open',
			resolution_notes TEXT,
			resolved_at TIMESTAMP WITH TIME ZONE,
			escalated BOOLEAN DEFAULT FALSE,
			escalated_to TEXT[],
			escalated_at TIMESTAMP WITH TIME ZONE,
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			metadata JSONB DEFAULT '{}'
		)`,

		`CREATE INDEX IF NOT EXISTS idx_job_alerts_execution ON job_alerts(execution_id)`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_job ON job_alerts(job_id)`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_tenant ON job_alerts(tenant_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_type ON job_alerts(alert_type)`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_severity ON job_alerts(severity, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_unresolved ON job_alerts(resolution_status, created_at DESC) WHERE resolution_status != 'resolved'`,
		`CREATE INDEX IF NOT EXISTS idx_job_alerts_unacknowledged ON job_alerts(acknowledged, created_at DESC) WHERE acknowledged = FALSE`,

		`COMMENT ON TABLE job_alerts IS 'Alert tracking for job failures and compliance incidents'`,
		`COMMENT ON COLUMN job_alerts.incident_id IS 'Reference to external incident management system'`,

		// 4. Job Metrics Table
		`CREATE TABLE IF NOT EXISTS job_metrics (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			job_id UUID NOT NULL REFERENCES scheduled_jobs(id) ON DELETE CASCADE,
			metric_date DATE NOT NULL,
			total_executions INT DEFAULT 0,
			successful_executions INT DEFAULT 0,
			failed_executions INT DEFAULT 0,
			timeout_executions INT DEFAULT 0,
			cancelled_executions INT DEFAULT 0,
			avg_duration_seconds NUMERIC(10, 2),
			min_duration_seconds NUMERIC(10, 2),
			max_duration_seconds NUMERIC(10, 2),
			p95_duration_seconds NUMERIC(10, 2),
			p99_duration_seconds NUMERIC(10, 2),
			total_items_processed BIGINT DEFAULT 0,
			total_items_succeeded BIGINT DEFAULT 0,
			total_items_failed BIGINT DEFAULT 0,
			total_items_skipped BIGINT DEFAULT 0,
			success_rate NUMERIC(5, 2),
			failure_rate NUMERIC(5, 2),
			avg_retry_count NUMERIC(5, 2),
			total_alerts INT DEFAULT 0,
			critical_alerts INT DEFAULT 0,
			warning_alerts INT DEFAULT 0,
			avg_cpu_usage NUMERIC(5, 2),
			avg_memory_usage_mb NUMERIC(10, 2),
			created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
			UNIQUE(tenant_id, job_id, metric_date)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_job_metrics_tenant_date ON job_metrics(tenant_id, metric_date DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_metrics_job_date ON job_metrics(job_id, metric_date DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_job_metrics_success_rate ON job_metrics(success_rate) WHERE success_rate < 95.0`,

		`COMMENT ON TABLE job_metrics IS 'Daily aggregated metrics for job performance and reliability'`,

		// 5. Functions
		`CREATE OR REPLACE FUNCTION calculate_next_run(
			p_cron_expression VARCHAR,
			p_timezone VARCHAR DEFAULT 'UTC',
			p_from_time TIMESTAMP WITH TIME ZONE DEFAULT NOW()
		) RETURNS TIMESTAMP WITH TIME ZONE AS $$
		DECLARE
			v_next_run TIMESTAMP WITH TIME ZONE;
		BEGIN
			v_next_run := p_from_time + INTERVAL '1 hour';
			RETURN v_next_run;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION calculate_next_run IS 'Calculate next execution time from cron expression'`,

		`CREATE OR REPLACE FUNCTION update_job_metrics(
			p_execution_id UUID
		) RETURNS VOID AS $$
		DECLARE
			v_execution RECORD;
			v_metric_date DATE;
		BEGIN
			SELECT * INTO v_execution
			FROM job_executions
			WHERE id = p_execution_id;
			
			IF NOT FOUND THEN
				RETURN;
			END IF;
			
			v_metric_date := DATE(v_execution.completed_at);
			
			INSERT INTO job_metrics (
				tenant_id,
				job_id,
				metric_date,
				total_executions,
				successful_executions,
				failed_executions,
				timeout_executions,
				avg_duration_seconds,
				total_items_processed,
				total_items_succeeded,
				total_items_failed
			) VALUES (
				v_execution.tenant_id,
				v_execution.job_id,
				v_metric_date,
				1,
				CASE WHEN v_execution.status = 'completed' THEN 1 ELSE 0 END,
				CASE WHEN v_execution.status = 'failed' THEN 1 ELSE 0 END,
				CASE WHEN v_execution.status = 'timeout' THEN 1 ELSE 0 END,
				v_execution.duration_seconds,
				v_execution.items_processed,
				v_execution.items_succeeded,
				v_execution.items_failed
			)
			ON CONFLICT (tenant_id, job_id, metric_date) DO UPDATE
			SET total_executions = job_metrics.total_executions + 1,
				successful_executions = job_metrics.successful_executions + 
					CASE WHEN v_execution.status = 'completed' THEN 1 ELSE 0 END,
				failed_executions = job_metrics.failed_executions + 
					CASE WHEN v_execution.status = 'failed' THEN 1 ELSE 0 END,
				timeout_executions = job_metrics.timeout_executions + 
					CASE WHEN v_execution.status = 'timeout' THEN 1 ELSE 0 END,
				avg_duration_seconds = (
					(job_metrics.avg_duration_seconds * job_metrics.total_executions) + 
					COALESCE(v_execution.duration_seconds, 0)
				) / (job_metrics.total_executions + 1),
				total_items_processed = job_metrics.total_items_processed + v_execution.items_processed,
				total_items_succeeded = job_metrics.total_items_succeeded + v_execution.items_succeeded,
				total_items_failed = job_metrics.total_items_failed + v_execution.items_failed,
				updated_at = NOW();
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION update_job_metrics IS 'Update aggregated metrics after job execution'`,

		`CREATE OR REPLACE FUNCTION generate_idempotency_key(
			p_job_id UUID,
			p_execution_date DATE,
			p_pattern VARCHAR DEFAULT 'default'
		) RETURNS VARCHAR AS $$
		BEGIN
			CASE p_pattern
				WHEN 'daily' THEN
					RETURN CONCAT(p_job_id::TEXT, '-', TO_CHAR(p_execution_date, 'YYYY-MM-DD'));
				WHEN 'hourly' THEN
					RETURN CONCAT(p_job_id::TEXT, '-', TO_CHAR(NOW(), 'YYYY-MM-DD-HH24'));
				ELSE
					RETURN CONCAT(p_job_id::TEXT, '-', TO_CHAR(NOW(), 'YYYY-MM-DD-HH24-MI-SS-MS'));
			END CASE;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION generate_idempotency_key IS 'Generate idempotency key for safe re-execution'`,

		// 6. Views
		`CREATE OR REPLACE VIEW jobs_ready_for_execution AS
		SELECT 
			j.id AS job_id,
			j.tenant_id,
			j.job_name,
			j.job_type,
			j.priority,
			j.next_run_at,
			j.job_config,
			j.timeout_seconds,
			j.max_retries,
			j.idempotent,
			EXISTS(
				SELECT 1 FROM job_executions e
				WHERE e.job_id = j.id
				AND e.status = 'running'
				LIMIT 1
			) AS is_currently_running,
			(
				SELECT status 
				FROM job_executions e 
				WHERE e.job_id = j.id 
				ORDER BY e.created_at DESC 
				LIMIT 1
			) AS last_execution_status,
			j.concurrent_execution_allowed
		FROM scheduled_jobs j
		WHERE j.enabled = TRUE
		AND j.next_run_at <= NOW()
		AND (
			j.concurrent_execution_allowed = TRUE
			OR NOT EXISTS(
				SELECT 1 FROM job_executions e
				WHERE e.job_id = j.id
				AND e.status = 'running'
			)
		)
		ORDER BY j.priority ASC, j.next_run_at ASC`,

		`COMMENT ON VIEW jobs_ready_for_execution IS 'Jobs ready to execute based on schedule and concurrency rules'`,

		`CREATE OR REPLACE VIEW job_health_dashboard AS
		SELECT 
			j.id AS job_id,
			j.tenant_id,
			j.job_name,
			j.job_type,
			j.enabled,
			j.last_run_at,
			j.next_run_at,
			(
				SELECT COUNT(*) 
				FROM job_executions e 
				WHERE e.job_id = j.id 
				AND e.created_at >= NOW() - INTERVAL '24 hours'
			) AS executions_24h,
			(
				SELECT COUNT(*) 
				FROM job_executions e 
				WHERE e.job_id = j.id 
				AND e.status = 'completed'
				AND e.created_at >= NOW() - INTERVAL '24 hours'
			) AS successful_24h,
			(
				SELECT COUNT(*) 
				FROM job_executions e 
				WHERE e.job_id = j.id 
				AND e.status = 'failed'
				AND e.created_at >= NOW() - INTERVAL '24 hours'
			) AS failed_24h,
			(
				SELECT avg_duration_seconds 
				FROM job_metrics m 
				WHERE m.job_id = j.id 
				ORDER BY m.metric_date DESC 
				LIMIT 1
			) AS avg_duration_seconds,
			(
				SELECT success_rate 
				FROM job_metrics m 
				WHERE m.job_id = j.id 
				ORDER BY m.metric_date DESC 
				LIMIT 1
			) AS success_rate,
			(
				SELECT COUNT(*) 
				FROM job_alerts a 
				WHERE a.job_id = j.id 
				AND a.resolution_status = 'open'
			) AS open_alerts,
			(
				SELECT COUNT(*) 
				FROM job_alerts a 
				WHERE a.job_id = j.id 
				AND a.severity = 'critical'
				AND a.resolution_status = 'open'
			) AS critical_alerts
		FROM scheduled_jobs j
		ORDER BY 
			CASE WHEN j.enabled THEN 0 ELSE 1 END,
			(SELECT COUNT(*) FROM job_alerts a WHERE a.job_id = j.id AND a.severity = 'critical' AND a.resolution_status = 'open') DESC`,

		`COMMENT ON VIEW job_health_dashboard IS 'Real-time job health and performance metrics'`,

		// ============================================
		// THREAT INTELLIGENCE INTEGRATION
		// ============================================

		// Threat Intelligence Feeds Metadata table
		`CREATE TABLE IF NOT EXISTS threat_intelligence_feeds (
			feed_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			feed_name VARCHAR(100) NOT NULL UNIQUE,
			feed_type VARCHAR(50) NOT NULL,
			feed_url TEXT NOT NULL,
			enabled BOOLEAN DEFAULT true,
			last_sync_time TIMESTAMP,
			sync_status VARCHAR(50),
			sync_interval_hours INTEGER DEFAULT 6,
			record_count INTEGER DEFAULT 0,
			api_key_required BOOLEAN DEFAULT false,
			api_key_encrypted TEXT,
			rate_limit_per_minute INTEGER,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_by UUID,
			CONSTRAINT chk_sync_status CHECK (sync_status IN ('success', 'failed', 'in_progress', 'pending'))
		)`,

		// Cached Vulnerability Data table
		`CREATE TABLE IF NOT EXISTS threat_intelligence_vulnerabilities (
			vuln_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			cve_id VARCHAR(50) NOT NULL,
			source_feed VARCHAR(100) NOT NULL,
			title TEXT,
			description TEXT,
			severity VARCHAR(20) NOT NULL,
			cvss_score DECIMAL(3,1),
			cvss_vector TEXT,
			package_name TEXT,
			ecosystem VARCHAR(50),
			cpe_match TEXT[],
			purl TEXT,
			affected_versions JSONB,
			affected_version_list TEXT[],
			fixed_version VARCHAR(100),
			exploited_in_wild BOOLEAN DEFAULT false,
			exploit_available BOOLEAN DEFAULT false,
			exploit_maturity VARCHAR(50),
			reference_urls JSONB,
			cwe_ids TEXT[],
			cisa_required_action TEXT,
			cisa_due_date DATE,
			cisa_vulnerability_name TEXT,
			mitre_tactics TEXT[],
			mitre_techniques TEXT[],
			published_date TIMESTAMP,
			last_modified_date TIMESTAMP,
			last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			is_active BOOLEAN DEFAULT true,
			is_withdrawn BOOLEAN DEFAULT false,
			CONSTRAINT unique_cve_feed UNIQUE (cve_id, source_feed)
		)`,

		// Indexes for vulnerability correlation
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_package_name ON threat_intelligence_vulnerabilities (package_name)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_ecosystem ON threat_intelligence_vulnerabilities (ecosystem)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_severity ON threat_intelligence_vulnerabilities (severity)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_cvss_score ON threat_intelligence_vulnerabilities (cvss_score DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_exploited ON threat_intelligence_vulnerabilities (exploited_in_wild) WHERE exploited_in_wild = true`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_active ON threat_intelligence_vulnerabilities (is_active) WHERE is_active = true`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_published ON threat_intelligence_vulnerabilities (published_date DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_purl ON threat_intelligence_vulnerabilities (purl)`,

		// GIN indexes for array and JSONB columns
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_cpe_match ON threat_intelligence_vulnerabilities USING GIN (cpe_match)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_affected_versions ON threat_intelligence_vulnerabilities USING GIN (affected_versions)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_vuln_reference_urls ON threat_intelligence_vulnerabilities USING GIN (reference_urls)`,

		// Artifact Vulnerability Correlations table
		`CREATE TABLE IF NOT EXISTS threat_intelligence_correlations (
			correlation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			artifact_name TEXT NOT NULL,
			artifact_version VARCHAR(100),
			artifact_type VARCHAR(50),
			vuln_id UUID NOT NULL REFERENCES threat_intelligence_vulnerabilities(vuln_id),
			cve_id VARCHAR(50) NOT NULL,
			match_type VARCHAR(50),
			match_confidence DECIMAL(3,2),
			risk_level VARCHAR(20),
			exploitable BOOLEAN DEFAULT false,
			patch_available BOOLEAN DEFAULT false,
			remediation_notes TEXT,
			first_detected TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_verified TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			resolved_at TIMESTAMP,
			resolution_method VARCHAR(100),
			status VARCHAR(50) DEFAULT 'active',
			suppressed_by UUID,
			suppressed_reason TEXT,
			CONSTRAINT chk_correlation_status CHECK (status IN ('active', 'resolved', 'suppressed', 'false_positive'))
		)`,

		// Indexes for correlation tracking
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_tenant ON threat_intelligence_correlations (tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_artifact ON threat_intelligence_correlations (artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_vuln ON threat_intelligence_correlations (vuln_id)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_status ON threat_intelligence_correlations (status) WHERE status = 'active'`,
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_risk ON threat_intelligence_correlations (risk_level)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_corr_exploitable ON threat_intelligence_correlations (exploitable) WHERE exploitable = true`,

		// Sync Audit Log table
		`CREATE TABLE IF NOT EXISTS threat_intelligence_sync_log (
			log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			sync_id VARCHAR(100) NOT NULL,
			feed_name VARCHAR(100) NOT NULL,
			sync_status VARCHAR(50) NOT NULL,
			started_at TIMESTAMP NOT NULL,
			completed_at TIMESTAMP,
			duration_seconds INTEGER,
			records_fetched INTEGER DEFAULT 0,
			records_synced INTEGER DEFAULT 0,
			records_updated INTEGER DEFAULT 0,
			records_failed INTEGER DEFAULT 0,
			error_message TEXT,
			error_details JSONB,
			api_calls_made INTEGER DEFAULT 0,
			api_rate_limited BOOLEAN DEFAULT false,
			CONSTRAINT chk_sync_log_status CHECK (sync_status IN ('in_progress', 'success', 'failed', 'partial'))
		)`,

		`CREATE INDEX IF NOT EXISTS idx_ti_sync_log_feed ON threat_intelligence_sync_log (feed_name)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_sync_log_status ON threat_intelligence_sync_log (sync_status)`,
		`CREATE INDEX IF NOT EXISTS idx_ti_sync_log_started ON threat_intelligence_sync_log (started_at DESC)`,

		// Feed Statistics View
		`CREATE OR REPLACE VIEW threat_intelligence_feed_stats AS
		SELECT 
			f.feed_name,
			f.feed_type,
			f.enabled,
			f.last_sync_time,
			f.sync_status,
			f.record_count,
			COUNT(v.vuln_id) AS total_vulnerabilities,
			COUNT(v.vuln_id) FILTER (WHERE v.severity = 'CRITICAL') AS critical_count,
			COUNT(v.vuln_id) FILTER (WHERE v.severity = 'HIGH') AS high_count,
			COUNT(v.vuln_id) FILTER (WHERE v.severity = 'MEDIUM') AS medium_count,
			COUNT(v.vuln_id) FILTER (WHERE v.severity = 'LOW') AS low_count,
			COUNT(v.vuln_id) FILTER (WHERE v.exploited_in_wild = true) AS exploited_count,
			MAX(v.published_date) AS latest_vulnerability_date
		FROM threat_intelligence_feeds f
		LEFT JOIN threat_intelligence_vulnerabilities v ON v.source_feed = f.feed_name AND v.is_active = true
		GROUP BY f.feed_id, f.feed_name, f.feed_type, f.enabled, f.last_sync_time, f.sync_status, f.record_count`,

		// Artifact Risk View
		`CREATE OR REPLACE VIEW artifact_threat_risk AS
		SELECT 
			c.tenant_id,
			c.artifact_id,
			c.artifact_name,
			c.artifact_version,
			c.artifact_type,
			COUNT(c.correlation_id) AS total_vulnerabilities,
			COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'CRITICAL') AS critical_vulns,
			COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'HIGH') AS high_vulns,
			COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'MEDIUM') AS medium_vulns,
			COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'LOW') AS low_vulns,
			COUNT(c.correlation_id) FILTER (WHERE c.exploitable = true) AS exploitable_vulns,
			MAX(v.cvss_score) AS max_cvss_score,
			CASE 
				WHEN COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'CRITICAL' AND c.exploitable = true) > 0 THEN 'CRITICAL'
				WHEN COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'CRITICAL') > 0 THEN 'CRITICAL'
				WHEN COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'HIGH') > 0 THEN 'HIGH'
				WHEN COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'MEDIUM') > 0 THEN 'MEDIUM'
				WHEN COUNT(c.correlation_id) FILTER (WHERE c.risk_level = 'LOW') > 0 THEN 'LOW'
				ELSE 'NONE'
			END AS overall_risk
		FROM threat_intelligence_correlations c
		JOIN threat_intelligence_vulnerabilities v ON v.vuln_id = c.vuln_id
		WHERE c.status = 'active'
		GROUP BY c.tenant_id, c.artifact_id, c.artifact_name, c.artifact_version, c.artifact_type`,

		// Initial Feed Configuration
		`INSERT INTO threat_intelligence_feeds (feed_name, feed_type, feed_url, enabled, sync_interval_hours, api_key_required, rate_limit_per_minute)
		VALUES 
			('NVD', 'nvd', 'https://services.nvd.nist.gov/rest/json/cves/2.0', true, 6, true, 50),
			('CISA KEV', 'cisa', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', true, 12, false, NULL),
			('MITRE ATT&CK', 'mitre', 'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json', true, 24, false, NULL)
		ON CONFLICT (feed_name) DO NOTHING`,

		// Cleanup Functions
		`CREATE OR REPLACE FUNCTION cleanup_old_threat_intelligence() RETURNS INTEGER AS $$
		DECLARE
			deleted_count INTEGER;
		BEGIN
			DELETE FROM threat_intelligence_vulnerabilities
			WHERE is_active = false
			  AND is_withdrawn = true
			  AND last_modified_date < NOW() - INTERVAL '2 years';
			GET DIAGNOSTICS deleted_count = ROW_COUNT;
			RETURN deleted_count;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION cleanup_resolved_correlations() RETURNS INTEGER AS $$
		DECLARE
			deleted_count INTEGER;
		BEGIN
			DELETE FROM threat_intelligence_correlations
			WHERE status IN ('resolved', 'false_positive')
			  AND resolved_at < NOW() - INTERVAL '90 days';
			GET DIAGNOSTICS deleted_count = ROW_COUNT;
			RETURN deleted_count;
		END;
		$$ LANGUAGE plpgsql`,

		// Update Triggers
		`CREATE OR REPLACE FUNCTION update_threat_intel_feed_timestamp() RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_feed_timestamp ON threat_intelligence_feeds;
			CREATE TRIGGER trigger_update_feed_timestamp
			BEFORE UPDATE ON threat_intelligence_feeds
			FOR EACH ROW
			EXECUTE FUNCTION update_threat_intel_feed_timestamp();
		END $$`,

		// Comments
		`COMMENT ON TABLE threat_intelligence_feeds IS 'Configuration and metadata for external threat intelligence sources'`,
		`COMMENT ON TABLE threat_intelligence_vulnerabilities IS 'Cached vulnerability data from NVD, CISA, MITRE - used for offline correlation'`,
		`COMMENT ON TABLE threat_intelligence_correlations IS 'Tracks which artifacts are affected by which vulnerabilities'`,
		`COMMENT ON TABLE threat_intelligence_sync_log IS 'Audit log of feed synchronization operations'`,
		`COMMENT ON VIEW threat_intelligence_feed_stats IS 'Summary statistics for each threat intelligence feed'`,
		`COMMENT ON VIEW artifact_threat_risk IS 'Risk assessment for artifacts based on threat intelligence correlations'`,

		// ============================================================================
		// Migration 027: MITRE ATT&CK Framework Integration
		// ============================================================================

		// MITRE ATT&CK Tactics Table (TA0001, TA0002, etc.)
		`CREATE TABLE IF NOT EXISTS mitre_attack_tactics (
			tactic_id VARCHAR(20) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			shortname VARCHAR(100),
			url TEXT,
			last_updated TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_mitre_tactics_shortname ON mitre_attack_tactics(shortname)`,

		`COMMENT ON TABLE mitre_attack_tactics IS 'MITRE ATT&CK tactics (TA codes)'`,
		`COMMENT ON COLUMN mitre_attack_tactics.tactic_id IS 'ATT&CK tactic ID (TA0001)'`,
		`COMMENT ON COLUMN mitre_attack_tactics.shortname IS 'Tactic phase name (initial-access)'`,

		// MITRE ATT&CK Techniques Table (T1059, T1059.001, etc.)
		`CREATE TABLE IF NOT EXISTS mitre_attack_techniques (
			technique_id VARCHAR(20) PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			tactics JSONB,
			is_subtechnique BOOLEAN DEFAULT false,
			parent_technique VARCHAR(20),
			platforms TEXT[],
			data_sources TEXT[],
			url TEXT,
			created_date TIMESTAMP,
			modified_date TIMESTAMP,
			last_updated TIMESTAMP DEFAULT NOW(),
			created_at TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_mitre_techniques_name ON mitre_attack_techniques(name)`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_techniques_is_sub ON mitre_attack_techniques(is_subtechnique)`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_techniques_parent ON mitre_attack_techniques(parent_technique) WHERE parent_technique IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_techniques_tactics ON mitre_attack_techniques USING GIN(tactics)`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_techniques_platforms ON mitre_attack_techniques USING GIN(platforms)`,

		`COMMENT ON TABLE mitre_attack_techniques IS 'MITRE ATT&CK techniques and sub-techniques'`,
		`COMMENT ON COLUMN mitre_attack_techniques.technique_id IS 'ATT&CK technique ID (T1059.001)'`,
		`COMMENT ON COLUMN mitre_attack_techniques.tactics IS 'Associated kill chain phases'`,

		// MITRE ATT&CK Relationships Table (technique-to-technique mappings)
		`CREATE TABLE IF NOT EXISTS mitre_attack_relationships (
			relationship_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			source_technique_id VARCHAR(20) NOT NULL,
			target_technique_id VARCHAR(20) NOT NULL,
			relationship_type VARCHAR(50) NOT NULL,
			description TEXT,
			created_at TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_mitre_rel_source ON mitre_attack_relationships(source_technique_id)`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_rel_target ON mitre_attack_relationships(target_technique_id)`,
		`CREATE INDEX IF NOT EXISTS idx_mitre_rel_type ON mitre_attack_relationships(relationship_type)`,

		`COMMENT ON TABLE mitre_attack_relationships IS 'Relationships between ATT&CK techniques (uses, mitigates, detects)'`,

		// CWE to ATT&CK Mapping Table
		`CREATE TABLE IF NOT EXISTS cwe_to_attack_mapping (
			mapping_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			cwe_id VARCHAR(20) NOT NULL,
			technique_id VARCHAR(20) NOT NULL,
			confidence DECIMAL(3,2) CHECK (confidence >= 0.0 AND confidence <= 1.0),
			rationale TEXT,
			created_at TIMESTAMP DEFAULT NOW(),
			updated_at TIMESTAMP DEFAULT NOW(),
			UNIQUE(cwe_id, technique_id)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_cwe_mapping_cwe ON cwe_to_attack_mapping(cwe_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cwe_mapping_technique ON cwe_to_attack_mapping(technique_id)`,
		`CREATE INDEX IF NOT EXISTS idx_cwe_mapping_confidence ON cwe_to_attack_mapping(confidence DESC)`,

		`COMMENT ON TABLE cwe_to_attack_mapping IS 'Maps CWE weaknesses to ATT&CK techniques'`,
		`COMMENT ON COLUMN cwe_to_attack_mapping.confidence IS 'Mapping confidence score (0.0-1.0)'`,

		// Add ATT&CK context columns to threat_intelligence_correlations
		`ALTER TABLE threat_intelligence_correlations
		ADD COLUMN IF NOT EXISTS attack_techniques JSONB,
		ADD COLUMN IF NOT EXISTS kill_chain_phase VARCHAR(50)`,

		`CREATE INDEX IF NOT EXISTS idx_correlations_attack_techniques ON threat_intelligence_correlations USING GIN(attack_techniques)`,
		`CREATE INDEX IF NOT EXISTS idx_correlations_kill_chain ON threat_intelligence_correlations(kill_chain_phase) WHERE kill_chain_phase IS NOT NULL`,

		`COMMENT ON COLUMN threat_intelligence_correlations.attack_techniques IS 'Array of ATT&CK techniques from CWE mapping'`,
		`COMMENT ON COLUMN threat_intelligence_correlations.kill_chain_phase IS 'Primary kill chain phase (earliest in attack sequence)'`,

		// Views for Attack Surface Analysis
		`CREATE OR REPLACE VIEW attack_surface_by_phase AS
		SELECT 
			tenant_id,
			kill_chain_phase,
			COUNT(DISTINCT correlation_id) AS vulnerability_count,
			COUNT(DISTINCT artifact_id) AS affected_artifacts,
			AVG(cvss_score) AS avg_cvss,
			MAX(cvss_score) AS max_cvss
		FROM threat_intelligence_correlations c
		JOIN threat_intelligence_vulnerabilities v ON v.vuln_id = c.vuln_id
		WHERE status = 'active' AND kill_chain_phase IS NOT NULL
		GROUP BY tenant_id, kill_chain_phase
		ORDER BY tenant_id, kill_chain_phase`,

		`CREATE OR REPLACE VIEW technique_coverage AS
		SELECT 
			t.technique_id,
			t.name,
			t.tactics,
			COUNT(DISTINCT c.correlation_id) AS active_correlations,
			COUNT(DISTINCT c.artifact_id) AS affected_artifacts,
			COUNT(DISTINCT c.tenant_id) AS affected_tenants,
			MAX(v.cvss_score) AS max_cvss
		FROM mitre_attack_techniques t
		JOIN cwe_to_attack_mapping m ON m.technique_id = t.technique_id
		LEFT JOIN threat_intelligence_correlations c ON c.attack_techniques @> jsonb_build_array(jsonb_build_object('technique_id', t.technique_id))
		LEFT JOIN threat_intelligence_vulnerabilities v ON v.vuln_id = c.vuln_id
		GROUP BY t.technique_id, t.name, t.tactics
		ORDER BY active_correlations DESC NULLS LAST`,

		`COMMENT ON VIEW attack_surface_by_phase IS 'Attack surface analysis by kill chain phase'`,
		`COMMENT ON VIEW technique_coverage IS 'ATT&CK technique usage across all artifacts'`,

		// Functions for ATT&CK Analysis
		`CREATE OR REPLACE FUNCTION get_attack_techniques_for_cve(p_cve_id VARCHAR)
		RETURNS TABLE (
			technique_id VARCHAR,
			name VARCHAR,
			tactics JSONB,
			confidence DECIMAL,
			cwe_mapping VARCHAR
		) AS $$
		BEGIN
			RETURN QUERY
			SELECT DISTINCT
				t.technique_id,
				t.name,
				t.tactics,
				m.confidence,
				m.cwe_id
			FROM threat_intelligence_vulnerabilities v
			CROSS JOIN LATERAL jsonb_array_elements_text(v.cwes) AS cwe_entry
			JOIN cwe_to_attack_mapping m ON m.cwe_id = cwe_entry
			JOIN mitre_attack_techniques t ON t.technique_id = m.technique_id
			WHERE v.cve_id = p_cve_id
			ORDER BY m.confidence DESC;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION get_attack_path_for_artifact(p_artifact_id UUID)
		RETURNS TABLE (
			kill_chain_phase VARCHAR,
			phase_order INTEGER,
			technique_count INTEGER,
			vulnerability_count INTEGER,
			max_cvss DECIMAL
		) AS $$
		BEGIN
			RETURN QUERY
			WITH phase_mapping AS (
				SELECT phase, row_number() OVER () AS phase_order
				FROM (VALUES
					('initial-access'),
					('execution'),
					('persistence'),
					('privilege-escalation'),
					('defense-evasion'),
					('credential-access'),
					('discovery'),
					('lateral-movement'),
					('collection'),
					('exfiltration'),
					('impact')
				) AS phases(phase)
			)
			SELECT 
				c.kill_chain_phase,
				pm.phase_order,
				COUNT(DISTINCT jsonb_array_elements(c.attack_techniques)->>'technique_id')::INTEGER AS technique_count,
				COUNT(DISTINCT c.correlation_id)::INTEGER AS vulnerability_count,
				MAX(v.cvss_score) AS max_cvss
			FROM threat_intelligence_correlations c
			JOIN threat_intelligence_vulnerabilities v ON v.vuln_id = c.vuln_id
			LEFT JOIN phase_mapping pm ON pm.phase = c.kill_chain_phase
			WHERE c.artifact_id = p_artifact_id
			  AND c.status = 'active'
			  AND c.kill_chain_phase IS NOT NULL
			GROUP BY c.kill_chain_phase, pm.phase_order
			ORDER BY pm.phase_order;
		END;
		$$ LANGUAGE plpgsql`,

		`COMMENT ON FUNCTION get_attack_techniques_for_cve IS 'Maps CVE to ATT&CK techniques via CWE'`,
		`COMMENT ON FUNCTION get_attack_path_for_artifact IS 'Returns ordered attack path for artifact'`,

		// Update Triggers for MITRE Tables
		`CREATE OR REPLACE FUNCTION update_mitre_timestamp() RETURNS TRIGGER AS $$
		BEGIN
			NEW.last_updated = NOW();
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_mitre_tactic_timestamp ON mitre_attack_tactics;
			CREATE TRIGGER trigger_update_mitre_tactic_timestamp
			BEFORE UPDATE ON mitre_attack_tactics
			FOR EACH ROW
			EXECUTE FUNCTION update_mitre_timestamp();
		END $$`,

		`DO $$
		BEGIN
			DROP TRIGGER IF EXISTS trigger_update_mitre_technique_timestamp ON mitre_attack_techniques;
			CREATE TRIGGER trigger_update_mitre_technique_timestamp
			BEFORE UPDATE ON mitre_attack_techniques
			FOR EACH ROW
			EXECUTE FUNCTION update_mitre_timestamp();
		END $$`,

		// Insert Initial Tactic Data (14 ATT&CK tactics)
		`INSERT INTO mitre_attack_tactics (tactic_id, name, shortname, description, url) VALUES
			('TA0001', 'Initial Access', 'initial-access', 'Techniques used to gain initial access', 'https://attack.mitre.org/tactics/TA0001'),
			('TA0002', 'Execution', 'execution', 'Techniques used to run malicious code', 'https://attack.mitre.org/tactics/TA0002'),
			('TA0003', 'Persistence', 'persistence', 'Techniques used to maintain access', 'https://attack.mitre.org/tactics/TA0003'),
			('TA0004', 'Privilege Escalation', 'privilege-escalation', 'Techniques used to gain higher privileges', 'https://attack.mitre.org/tactics/TA0004'),
			('TA0005', 'Defense Evasion', 'defense-evasion', 'Techniques used to avoid detection', 'https://attack.mitre.org/tactics/TA0005'),
			('TA0006', 'Credential Access', 'credential-access', 'Techniques used to steal credentials', 'https://attack.mitre.org/tactics/TA0006'),
			('TA0007', 'Discovery', 'discovery', 'Techniques used to gain knowledge about the system', 'https://attack.mitre.org/tactics/TA0007'),
			('TA0008', 'Lateral Movement', 'lateral-movement', 'Techniques used to move through the environment', 'https://attack.mitre.org/tactics/TA0008'),
			('TA0009', 'Collection', 'collection', 'Techniques used to gather data of interest', 'https://attack.mitre.org/tactics/TA0009'),
			('TA0010', 'Exfiltration', 'exfiltration', 'Techniques used to steal data', 'https://attack.mitre.org/tactics/TA0010'),
			('TA0011', 'Impact', 'impact', 'Techniques used to manipulate or destroy systems', 'https://attack.mitre.org/tactics/TA0011'),
			('TA0040', 'Command and Control', 'command-and-control', 'Techniques used to communicate with compromised systems', 'https://attack.mitre.org/tactics/TA0040')
		ON CONFLICT (tactic_id) DO UPDATE SET
			name = EXCLUDED.name,
			shortname = EXCLUDED.shortname,
			description = EXCLUDED.description,
			url = EXCLUDED.url,
			last_updated = NOW()`,

		// ============================================
		// MIGRATION 028: CWE → MITRE ATT&CK Mappings
		// ============================================
		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-78', 'T1059', 1.0, 'OS command injection directly enables arbitrary command execution', CURRENT_TIMESTAMP),
			('CWE-77', 'T1059', 1.0, 'Command injection enables code execution', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-89', 'T1190', 1.0, 'SQL injection exploits web applications', CURRENT_TIMESTAMP),
			('CWE-89', 'T1213', 1.0, 'SQL injection enables database extraction', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-94', 'T1190', 1.0, 'Code injection in web apps', CURRENT_TIMESTAMP),
			('CWE-94', 'T1059', 1.0, 'Code injection enables command execution', CURRENT_TIMESTAMP),
			('CWE-94', 'T1203', 1.0, 'Code injection enables RCE', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-502', 'T1203', 1.0, 'Deserialization enables remote code execution', CURRENT_TIMESTAMP),
			('CWE-502', 'T1059', 0.75, 'Deserialization often leads to command execution', CURRENT_TIMESTAMP),
			('CWE-502', 'T1190', 1.0, 'Deserialization in web services', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-79', 'T1189', 1.0, 'XSS enables client-side attacks', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-22', 'T1083', 1.0, 'Path traversal enables file system exploration', CURRENT_TIMESTAMP),
			('CWE-22', 'T1005', 0.75, 'Path traversal can exfiltrate local files', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-20', 'T1190', 0.75, 'Input validation flaws often exploited in web apps', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-287', 'T1078', 1.0, 'Authentication bypass enables account takeover', CURRENT_TIMESTAMP),
			('CWE-798', 'T1078', 1.0, 'Hardcoded credentials provide valid account access', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-269', 'T1068', 1.0, 'Improper privilege management enables escalation', CURRENT_TIMESTAMP),
			('CWE-284', 'T1068', 0.75, 'Access control flaws enable privilege escalation', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-119', 'T1203', 1.0, 'Buffer overflows enable code execution', CURRENT_TIMESTAMP),
			('CWE-787', 'T1203', 1.0, 'Out-of-bounds write enables exploitation', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-918', 'T1190', 1.0, 'SSRF exploits server-side logic', CURRENT_TIMESTAMP),
			('CWE-918', 'T1071', 0.75, 'SSRF abuses application protocols', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-611', 'T1190', 1.0, 'XXE exploits XML parsers', CURRENT_TIMESTAMP),
			('CWE-611', 'T1005', 1.0, 'XXE enables file disclosure', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-90', 'T1190', 1.0, 'LDAP injection exploits directory services', CURRENT_TIMESTAMP),
			('CWE-643', 'T1190', 1.0, 'XPath injection exploits XML queries', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-200', 'T1040', 0.75, 'Information exposure can leak network data', CURRENT_TIMESTAMP),
			('CWE-522', 'T1555', 1.0, 'Insufficiently protected credentials', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-362', 'T1068', 0.75, 'Race conditions can enable privilege escalation', CURRENT_TIMESTAMP),
			('CWE-362', 'T1203', 0.75, 'Time-of-check to time-of-use vulnerabilities', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-327', 'T1557', 1.0, 'Weak crypto enables MITM attacks', CURRENT_TIMESTAMP),
			('CWE-295', 'T1557', 1.0, 'Certificate validation bypass enables MITM', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-1321', 'T1203', 1.0, 'Prototype pollution enables code execution', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-400', 'T1499', 1.0, 'Resource exhaustion causes DoS', CURRENT_TIMESTAMP),
			('CWE-404', 'T1499', 0.75, 'Improper resource shutdown', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-601', 'T1566', 0.75, 'Open redirects used in phishing campaigns', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-384', 'T1563', 1.0, 'Session fixation enables hijacking', CURRENT_TIMESTAMP),
			('CWE-613', 'T1563', 1.0, 'Insufficient session expiration', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-416', 'T1203', 1.0, 'Use-after-free enables exploitation', CURRENT_TIMESTAMP),
			('CWE-476', 'T1499', 0.75, 'NULL pointer dereference causes crashes', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		`INSERT INTO cwe_to_attack_mapping (cwe_id, technique_id, confidence, rationale, created_at) VALUES
			('CWE-59', 'T1068', 0.75, 'Link following can escalate privileges', CURRENT_TIMESTAMP)
		ON CONFLICT (cwe_id, technique_id) DO NOTHING`,

		// ============================================
		// MIGRATION 038: ENTERPRISE FEATURES
		// ============================================

		// Create compliance_validations table
		`CREATE TABLE IF NOT EXISTS compliance_validations (
			validation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			frameworks TEXT[] NOT NULL,
			overall_status VARCHAR(50) NOT NULL,
			score DECIMAL(5,2),
			total_controls INTEGER,
			passed_controls INTEGER,
			failed_controls INTEGER,
			findings JSONB,
			recommendations JSONB,
			validated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			validated_by VARCHAR(255),
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_compliance_validations_tenant ON compliance_validations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_validations_status ON compliance_validations(overall_status)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_validations_date ON compliance_validations(validated_at DESC)`,

		// Create evidence_exports table
		`CREATE TABLE IF NOT EXISTS evidence_exports (
			export_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			user_id UUID NOT NULL,
			evidence_types TEXT[] NOT NULL,
			format VARCHAR(20) NOT NULL,
			status VARCHAR(50) NOT NULL DEFAULT 'pending',
			file_path TEXT,
			file_size BIGINT,
			checksum VARCHAR(64),
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			completed_at TIMESTAMP,
			expires_at TIMESTAMP,
			metadata JSONB
		)`,

		`CREATE INDEX IF NOT EXISTS idx_evidence_exports_tenant ON evidence_exports(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_exports_status ON evidence_exports(status)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_exports_created ON evidence_exports(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_exports_expires ON evidence_exports(expires_at)`,

		// Create compliance_schedules table
		`CREATE TABLE IF NOT EXISTS compliance_schedules (
			schedule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			frameworks TEXT[] NOT NULL,
			schedule_expression VARCHAR(255) NOT NULL,
			enabled BOOLEAN NOT NULL DEFAULT true,
			last_run TIMESTAMP,
			next_run TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_compliance_schedules_tenant ON compliance_schedules(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_compliance_schedules_next_run ON compliance_schedules(next_run) WHERE enabled = true`,

		// Create kms_configurations table
		`CREATE TABLE IF NOT EXISTS kms_configurations (
			config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL,
			mode VARCHAR(20) NOT NULL,
			configuration JSONB NOT NULL,
			status VARCHAR(50) NOT NULL DEFAULT 'active',
			last_tested TIMESTAMP,
			key_rotation_policy JSONB,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, provider)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_kms_configurations_tenant ON kms_configurations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_configurations_provider ON kms_configurations(provider)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_configurations_status ON kms_configurations(status)`,

		// Create air_gapped_configurations table
		`CREATE TABLE IF NOT EXISTS air_gapped_configurations (
			config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			mode VARCHAR(20) NOT NULL,
			enabled BOOLEAN NOT NULL DEFAULT false,
			package_repos JSONB,
			docker_registries JSONB,
			local_cache_path TEXT,
			proxy_settings JSONB,
			last_sync TIMESTAMP,
			sync_status VARCHAR(50),
			package_manifest JSONB,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_air_gapped_tenant ON air_gapped_configurations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_enabled ON air_gapped_configurations(enabled)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_sync_status ON air_gapped_configurations(sync_status)`,

		// Add audit triggers for enterprise feature tables (PostgreSQL doesn't support IF NOT EXISTS for triggers)
		`DROP TRIGGER IF EXISTS update_compliance_schedules_updated_at ON compliance_schedules`,
		`CREATE TRIGGER update_compliance_schedules_updated_at BEFORE UPDATE ON compliance_schedules
		FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()`,

		`DROP TRIGGER IF EXISTS update_kms_configurations_updated_at ON kms_configurations`,
		`CREATE TRIGGER update_kms_configurations_updated_at BEFORE UPDATE ON kms_configurations
		FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()`,

		// Create KMS metrics table for monitoring and analytics
		`CREATE TABLE IF NOT EXISTS kms_metrics (
			metric_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL,
			operation VARCHAR(50) NOT NULL,
			key_id VARCHAR(255),
			success BOOLEAN NOT NULL DEFAULT true,
			duration_ms BIGINT NOT NULL,
			error_msg TEXT,
			metadata JSONB,
			timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_kms_metrics_tenant ON kms_metrics(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_metrics_provider ON kms_metrics(provider)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_metrics_operation ON kms_metrics(operation)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_metrics_timestamp ON kms_metrics(timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_metrics_success ON kms_metrics(success, timestamp DESC)`,

		// Create KMS rotation policies table for automated key rotation
		`CREATE TABLE IF NOT EXISTS kms_rotation_policies (
			policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL,
			enabled BOOLEAN NOT NULL DEFAULT true,
			schedule_type VARCHAR(20) NOT NULL DEFAULT 'interval',
			schedule VARCHAR(100) NOT NULL,
			max_key_age_days INTEGER NOT NULL DEFAULT 90,
			auto_rotate BOOLEAN NOT NULL DEFAULT true,
			notify_before_days INTEGER NOT NULL DEFAULT 7,
			last_run TIMESTAMP,
			next_run TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(tenant_id, provider)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_policies_tenant ON kms_rotation_policies(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_policies_next_run ON kms_rotation_policies(next_run) WHERE enabled = true`,
		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_policies_enabled ON kms_rotation_policies(enabled)`,

		`DROP TRIGGER IF EXISTS update_kms_rotation_policies_updated_at ON kms_rotation_policies`,
		`CREATE TRIGGER update_kms_rotation_policies_updated_at BEFORE UPDATE ON kms_rotation_policies
		FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()`,

		// Create KMS rotation events table for audit trail
		`CREATE TABLE IF NOT EXISTS kms_rotation_events (
			event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL,
			old_version INTEGER,
			new_version INTEGER NOT NULL,
			rotation_type VARCHAR(50) NOT NULL,
			triggered_by VARCHAR(100) NOT NULL,
			timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_events_tenant ON kms_rotation_events(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_events_timestamp ON kms_rotation_events(timestamp DESC)`,

		// Create KMS rotation failures table for error tracking
		`CREATE TABLE IF NOT EXISTS kms_rotation_failures (
			failure_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL,
			error_message TEXT NOT NULL,
			timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_failures_tenant ON kms_rotation_failures(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_kms_rotation_failures_timestamp ON kms_rotation_failures(timestamp DESC)`,

		`DROP TRIGGER IF EXISTS update_air_gapped_configurations_updated_at ON air_gapped_configurations`,
		`CREATE TRIGGER update_air_gapped_configurations_updated_at BEFORE UPDATE ON air_gapped_configurations
		FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()`,

		// ============================================
		// MIGRATION 030: SUPER ADMIN (BREAK-GLASS ACCESS)
		// ============================================

		// Add is_super_admin column to users table for platform operator role
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT false`,

		// Accounts issued with a generated or reset password must change it at first use
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS force_password_change BOOLEAN DEFAULT false`,

		// Create index for fast super admin lookups
		`CREATE INDEX IF NOT EXISTS idx_users_is_super_admin ON users(is_super_admin) WHERE is_super_admin = true`,

		// Create super_admin_actions table for comprehensive audit logging
		`CREATE TABLE IF NOT EXISTS super_admin_actions (
			action_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE SET NULL,
			action_type VARCHAR(100) NOT NULL,
			resource_type VARCHAR(100),
			resource_id UUID,
			justification TEXT NOT NULL,
			ip_address INET,
			user_agent TEXT,
			request_metadata JSONB,
			result VARCHAR(50) NOT NULL,
			error_message TEXT,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Create indexes for super admin audit queries
		`CREATE INDEX IF NOT EXISTS idx_super_admin_actions_user ON super_admin_actions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_super_admin_actions_tenant ON super_admin_actions(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_super_admin_actions_created ON super_admin_actions(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_super_admin_actions_action_type ON super_admin_actions(action_type)`,
		`CREATE INDEX IF NOT EXISTS idx_super_admin_actions_resource ON super_admin_actions(resource_type, resource_id)`,

		// Add system:super_admin permission for RBAC integration
		`DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM permissions WHERE name = 'system:super_admin') THEN
				INSERT INTO permissions (permission_id, tenant_id, name, description, resource, action, created_at)
				SELECT 
					gen_random_uuid(),
					tenant_id,
					'system:super_admin',
					'Platform administrator with break-glass access to all tenants and infrastructure',
					'system',
					'*',
					CURRENT_TIMESTAMP
				FROM tenants
				LIMIT 1;
			END IF;
		END $$`,

		// Add comment to users table documenting super admin column
		`COMMENT ON COLUMN users.is_super_admin IS 'Platform operator role with break-glass access. All actions are logged to super_admin_actions table with required justification.'`,

		// Add comment to super_admin_actions table
		`COMMENT ON TABLE super_admin_actions IS 'Comprehensive audit log for all platform administrator actions. Requires justification for every operation (break-glass pattern).'`,

		// ============================================
		// SSO CONFIGURATION TABLES (Migration 031)
		// Enterprise-grade multi-tenant SSO support
		// Compliance: CRA, SOC2, ISO 27001
		// ============================================

		// Create sso_providers table for tenant-specific SSO configurations
		`CREATE TABLE IF NOT EXISTS sso_providers (
			provider_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			-- Provider identification
			provider_name VARCHAR(255) NOT NULL,
			provider_type VARCHAR(50) NOT NULL,
			provider_slug VARCHAR(100) NOT NULL,
			
			-- Protocol-specific configuration (OIDC)
			oidc_issuer_url TEXT,
			oidc_client_id VARCHAR(500),
			oidc_client_secret TEXT,
			oidc_scopes TEXT[],
			oidc_authorization_endpoint TEXT,
			oidc_token_endpoint TEXT,
			oidc_userinfo_endpoint TEXT,
			oidc_jwks_uri TEXT,
			oidc_end_session_endpoint TEXT,
			
			-- Protocol-specific configuration (SAML)
			saml_entity_id TEXT,
			saml_sso_url TEXT,
			saml_slo_url TEXT,
			saml_certificate TEXT,
			saml_name_id_format VARCHAR(500),
			saml_attribute_mapping JSONB,
			saml_want_assertions_signed BOOLEAN DEFAULT true,
			saml_want_response_signed BOOLEAN DEFAULT true,
			
			-- Protocol-specific configuration (LDAP/AD)
			ldap_url TEXT,
			ldap_bind_dn TEXT,
			ldap_bind_password TEXT,
			ldap_base_dn TEXT,
			ldap_user_search_base TEXT,
			ldap_user_search_filter VARCHAR(500),
			ldap_group_search_base TEXT,
			ldap_group_search_filter VARCHAR(500),
			ldap_attribute_mapping JSONB,
			ldap_use_ssl BOOLEAN DEFAULT true,
			ldap_use_start_tls BOOLEAN DEFAULT false,
			
			-- User provisioning and attribute mapping
			auto_provision_users BOOLEAN DEFAULT true,
			auto_update_user_attributes BOOLEAN DEFAULT true,
			user_attribute_mapping JSONB,
			role_mapping JSONB,
			default_role VARCHAR(100),
			
			-- Security and compliance
			enabled BOOLEAN DEFAULT false,
			enforced BOOLEAN DEFAULT false,
			allowed_domains TEXT[],
			require_mfa BOOLEAN DEFAULT false,
			session_timeout_minutes INTEGER DEFAULT 480,
			
			-- Operational metadata
			status VARCHAR(50) DEFAULT 'draft',
			last_tested_at TIMESTAMP,
			last_test_result JSONB,
			last_sync_at TIMESTAMP,
			sync_status VARCHAR(50),
			error_message TEXT,
			
			-- Audit fields
			created_by UUID REFERENCES users(user_id),
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_by UUID REFERENCES users(user_id),
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			
			-- Constraints
			CONSTRAINT sso_providers_tenant_slug_unique UNIQUE (tenant_id, provider_slug),
			CONSTRAINT sso_providers_valid_type CHECK (provider_type IN ('oidc', 'saml', 'ldap', 'ad'))
		)`,

		// Create indexes for SSO providers
		`CREATE INDEX IF NOT EXISTS idx_sso_providers_tenant ON sso_providers(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_providers_type ON sso_providers(provider_type)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_providers_status ON sso_providers(status)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_providers_enabled ON sso_providers(enabled) WHERE enabled = true`,
		`CREATE INDEX IF NOT EXISTS idx_sso_providers_enforced ON sso_providers(enforced) WHERE enforced = true`,

		// Create sso_authentication_logs for audit trail
		`CREATE TABLE IF NOT EXISTS sso_authentication_logs (
			log_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider_id UUID NOT NULL REFERENCES sso_providers(provider_id) ON DELETE CASCADE,
			
			-- User information
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			user_email VARCHAR(255),
			user_identifier VARCHAR(500),
			
			-- Authentication details
			auth_method VARCHAR(50) NOT NULL,
			auth_status VARCHAR(50) NOT NULL,
			auth_timestamp TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			
			-- Request context
			ip_address INET,
			user_agent TEXT,
			request_id VARCHAR(255),
			session_id VARCHAR(255),
			
			-- IdP response details
			idp_response JSONB,
			error_code VARCHAR(100),
			error_message TEXT,
			
			-- Security metadata
			mfa_used BOOLEAN,
			device_fingerprint VARCHAR(255),
			risk_score DECIMAL(3,2),
			
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,

		// Create indexes for authentication logs
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_tenant ON sso_authentication_logs(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_provider ON sso_authentication_logs(provider_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_user ON sso_authentication_logs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_status ON sso_authentication_logs(auth_status)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_timestamp ON sso_authentication_logs(auth_timestamp DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_auth_logs_email ON sso_authentication_logs(user_email)`,

		// Create sso_user_mappings for IdP user to SecureStor user mapping
		`CREATE TABLE IF NOT EXISTS sso_user_mappings (
			mapping_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider_id UUID NOT NULL REFERENCES sso_providers(provider_id) ON DELETE CASCADE,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			
			-- IdP identifiers
			idp_user_id VARCHAR(500) NOT NULL,
			idp_user_email VARCHAR(255),
			idp_username VARCHAR(255),
			
			-- Provisioning metadata
			first_login_at TIMESTAMP,
			last_login_at TIMESTAMP,
			login_count INTEGER DEFAULT 0,
			
			-- User attributes from IdP
			idp_user_attributes JSONB,
			idp_groups TEXT[],
			
			-- SECURITY: Refresh token management (prevents token reuse)
			refresh_token TEXT,
			refresh_token_revoked_at TIMESTAMP,
			
			-- Sync status
			last_synced_at TIMESTAMP,
			sync_status VARCHAR(50),
			
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			
			-- Constraints
			CONSTRAINT sso_user_mappings_unique UNIQUE (provider_id, idp_user_id)
		)`,

		// Create indexes for user mappings
		`CREATE INDEX IF NOT EXISTS idx_sso_user_mappings_tenant ON sso_user_mappings(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_user_mappings_provider ON sso_user_mappings(provider_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_user_mappings_user ON sso_user_mappings(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_user_mappings_idp_user_id ON sso_user_mappings(idp_user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_user_mappings_idp_email ON sso_user_mappings(idp_user_email)`,

		// Create sso_metadata_cache for caching IdP metadata
		`CREATE TABLE IF NOT EXISTS sso_metadata_cache (
			cache_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			provider_id UUID NOT NULL REFERENCES sso_providers(provider_id) ON DELETE CASCADE,
			
			-- Cached metadata
			metadata_type VARCHAR(50) NOT NULL,
			metadata_content JSONB NOT NULL,
			metadata_url TEXT,
			
			-- Cache control
			cached_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			etag VARCHAR(255),
			last_modified TIMESTAMP,
			
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			
			CONSTRAINT sso_metadata_cache_unique UNIQUE (provider_id, metadata_type)
		)`,

		// Create indexes for metadata cache
		`CREATE INDEX IF NOT EXISTS idx_sso_metadata_cache_provider ON sso_metadata_cache(provider_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_metadata_cache_expires ON sso_metadata_cache(expires_at)`,

		// Create sso_session_state for OIDC/SAML state management
		`CREATE TABLE IF NOT EXISTS sso_session_state (
			state_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			provider_id UUID NOT NULL REFERENCES sso_providers(provider_id) ON DELETE CASCADE,
			
			-- OAuth2/OIDC state parameter
			state_value VARCHAR(500) UNIQUE NOT NULL,
			nonce VARCHAR(500),
			pkce_code_verifier VARCHAR(500),
			
			-- SAML RelayState
			relay_state VARCHAR(1000),
			saml_request_id VARCHAR(500),
			
			-- Original request context
			return_url TEXT,
			request_ip INET,
			request_user_agent TEXT,
			
			-- Security
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP,
			
			CONSTRAINT sso_session_state_not_expired CHECK (expires_at > created_at)
		)`,

		// Create indexes for session state
		`CREATE INDEX IF NOT EXISTS idx_sso_session_state_tenant ON sso_session_state(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_session_state_provider ON sso_session_state(provider_id)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_session_state_state ON sso_session_state(state_value)`,
		`CREATE INDEX IF NOT EXISTS idx_sso_session_state_expires ON sso_session_state(expires_at)`,

		// Create function to clean up expired session states
		`CREATE OR REPLACE FUNCTION cleanup_expired_sso_session_states()
		RETURNS INTEGER AS $$
		DECLARE
			deleted_count INTEGER;
		BEGIN
			DELETE FROM sso_session_state
			WHERE expires_at < CURRENT_TIMESTAMP
			OR (used_at IS NOT NULL AND used_at < CURRENT_TIMESTAMP - INTERVAL '1 hour');
			
			GET DIAGNOSTICS deleted_count = ROW_COUNT;
			RETURN deleted_count;
		END;
		$$ LANGUAGE plpgsql`,

		// Create trigger to update updated_at timestamps for SSO tables
		`CREATE OR REPLACE FUNCTION update_sso_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DROP TRIGGER IF EXISTS sso_providers_update_timestamp ON sso_providers`,
		`CREATE TRIGGER sso_providers_update_timestamp
		BEFORE UPDATE ON sso_providers
		FOR EACH ROW
		EXECUTE FUNCTION update_sso_updated_at()`,

		`DROP TRIGGER IF EXISTS sso_user_mappings_update_timestamp ON sso_user_mappings`,
		`CREATE TRIGGER sso_user_mappings_update_timestamp
		BEFORE UPDATE ON sso_user_mappings
		FOR EACH ROW
		EXECUTE FUNCTION update_sso_updated_at()`,

		// ============================================
		// AIR-GAPPED BUNDLE MANAGEMENT (Migration 020)
		// ============================================

		// Air-Gapped Bundles table
		`CREATE TABLE IF NOT EXISTS air_gapped_bundles (
		id SERIAL PRIMARY KEY,
		bundle_id VARCHAR(255) UNIQUE NOT NULL,
		bundle_name VARCHAR(500) NOT NULL,
		bundle_type VARCHAR(50) NOT NULL,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		created_by VARCHAR(255) NOT NULL,
		source_tenant VARCHAR(255) NOT NULL,
		target_tenant VARCHAR(255),
		version VARCHAR(50) DEFAULT '1.0',
		checksum VARCHAR(255) NOT NULL,
		artifact_count INTEGER DEFAULT 0,
		total_size BIGINT DEFAULT 0,
		path TEXT NOT NULL,
		manifest JSONB,
		metadata JSONB,
		updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`,

		// Air-Gapped Imports table
		`CREATE TABLE IF NOT EXISTS air_gapped_imports (
		id SERIAL PRIMARY KEY,
		bundle_id VARCHAR(255) NOT NULL,
		imported_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		imported_by VARCHAR(255) NOT NULL,
		target_tenant VARCHAR(255) NOT NULL,
		total_artifacts INTEGER DEFAULT 0,
		success_count INTEGER DEFAULT 0,
		failure_count INTEGER DEFAULT 0,
		skipped_count INTEGER DEFAULT 0,
		errors JSONB,
		metadata JSONB,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY (bundle_id) REFERENCES air_gapped_bundles(bundle_id) ON DELETE CASCADE
	)`,

		// Artifact Signatures table
		`CREATE TABLE IF NOT EXISTS artifact_signatures (
		id SERIAL PRIMARY KEY,
		artifact_id VARCHAR(255) NOT NULL,
		signature TEXT NOT NULL,
		algorithm VARCHAR(50) NOT NULL,
		public_key TEXT,
		signed_by VARCHAR(255),
		signed_at TIMESTAMP NOT NULL,
		verified BOOLEAN DEFAULT FALSE,
		certificate TEXT,
		created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
	)`,

		// Create indexes for air_gapped_bundles
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_bundles_source_tenant ON air_gapped_bundles(source_tenant)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_bundles_target_tenant ON air_gapped_bundles(target_tenant)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_bundles_created_at ON air_gapped_bundles(created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_bundles_bundle_type ON air_gapped_bundles(bundle_type)`,

		// Create indexes for air_gapped_imports
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_imports_bundle_id ON air_gapped_imports(bundle_id)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_imports_target_tenant ON air_gapped_imports(target_tenant)`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_imports_imported_at ON air_gapped_imports(imported_at)`,
		// Imports are recorded on the receiving site, which never exported the
		// bundle, so the import record can't reference air_gapped_bundles.
		`ALTER TABLE air_gapped_imports DROP CONSTRAINT IF EXISTS air_gapped_imports_bundle_id_fkey`,
		`CREATE INDEX IF NOT EXISTS idx_air_gapped_imports_bundle_tenant ON air_gapped_imports(bundle_id, target_tenant)`,

		// Create indexes for artifact_signatures
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_artifact_id ON artifact_signatures(artifact_id)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_signatures_signed_at ON artifact_signatures(signed_at)`,

		// ============================================
		// ENTERPRISE LICENSING SYSTEM (Migration 029)
		// ============================================

		// 1. Create licenses table
		`CREATE TABLE IF NOT EXISTS licenses (
			license_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			
			-- License metadata
			license_key TEXT NOT NULL UNIQUE,
			customer_name VARCHAR(255) NOT NULL,
			customer_email VARCHAR(255),
			customer_organization VARCHAR(255),
			
			-- License type
			deployment_scope VARCHAR(20) NOT NULL CHECK (deployment_scope IN ('self-hosted', 'saas', 'air-gapped', 'hybrid')),
			feature_tier VARCHAR(20) NOT NULL CHECK (feature_tier IN ('community', 'professional', 'enterprise', 'ultimate')),
			
			-- License features (JSON array of feature flags)
			enabled_features JSONB NOT NULL DEFAULT '[]',
			disabled_features JSONB DEFAULT '[]',
			
			-- Usage limits
			max_tenants INTEGER DEFAULT NULL,
			max_nodes INTEGER DEFAULT 1,
			max_storage_gb BIGINT DEFAULT NULL,
			max_artifacts BIGINT DEFAULT NULL,
			max_users INTEGER DEFAULT NULL,
			max_repositories INTEGER DEFAULT NULL,
			
			-- License validity
			issued_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			activated_at TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			grace_period_days INTEGER DEFAULT 30,
			
			-- License status
			status VARCHAR(20) NOT NULL DEFAULT 'inactive' CHECK (status IN ('inactive', 'active', 'expired', 'suspended', 'revoked')),
			
			-- Signature verification
			license_signature TEXT NOT NULL,
			signature_algorithm VARCHAR(50) DEFAULT 'RSA-SHA256',
			public_key_fingerprint VARCHAR(128),
			verified BOOLEAN DEFAULT false,
			verified_at TIMESTAMP,
			
			-- License source
			issuer VARCHAR(255) DEFAULT 'SecureStore Inc.',
			license_type VARCHAR(20) DEFAULT 'commercial' CHECK (license_type IN ('trial', 'commercial', 'nfr', 'educational', 'open-source')),
			
			-- Metadata
			metadata JSONB DEFAULT '{}',
			notes TEXT,
			
			-- Audit
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			created_by UUID REFERENCES users(user_id),
			activated_by UUID REFERENCES users(user_id)
		)`,

		// Indexes for licenses
		`CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status)`,
		`CREATE INDEX IF NOT EXISTS idx_licenses_expires_at ON licenses(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_licenses_tier ON licenses(feature_tier)`,
		`CREATE INDEX IF NOT EXISTS idx_licenses_deployment_scope ON licenses(deployment_scope)`,
		`CREATE INDEX IF NOT EXISTS idx_licenses_customer ON licenses(customer_name)`,

		// 2. Create license_features table (feature catalog)
		`CREATE TABLE IF NOT EXISTS license_features (
			feature_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			
			-- Feature identity
			feature_code VARCHAR(100) NOT NULL UNIQUE,
			feature_name VARCHAR(255) NOT NULL,
			feature_category VARCHAR(50) NOT NULL,
			
			-- Feature description
			description TEXT,
			documentation_url TEXT,
			
			-- Feature availability by tier
			available_in_community BOOLEAN DEFAULT false,
			available_in_professional BOOLEAN DEFAULT false,
			available_in_enterprise BOOLEAN DEFAULT true,
			available_in_ultimate BOOLEAN DEFAULT true,
			
			-- Feature status
			enabled BOOLEAN DEFAULT true,
			deprecated BOOLEAN DEFAULT false,
			deprecated_at TIMESTAMP,
			replacement_feature VARCHAR(100),
			
			-- Metadata
			metadata JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for license_features
		`CREATE INDEX IF NOT EXISTS idx_license_features_code ON license_features(feature_code)`,
		`CREATE INDEX IF NOT EXISTS idx_license_features_category ON license_features(feature_category)`,
		`CREATE INDEX IF NOT EXISTS idx_license_features_enabled ON license_features(enabled)`,

		// 3. Create license_usage_metrics table
		`CREATE TABLE IF NOT EXISTS license_usage_metrics (
			metric_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			license_id UUID NOT NULL REFERENCES licenses(license_id) ON DELETE CASCADE,
			
			-- Current usage
			current_tenants INTEGER DEFAULT 0,
			current_nodes INTEGER DEFAULT 0,
			current_storage_gb BIGINT DEFAULT 0,
			current_artifacts BIGINT DEFAULT 0,
			current_users INTEGER DEFAULT 0,
			current_repositories INTEGER DEFAULT 0,
			
			-- Peak usage (for billing/analytics)
			peak_tenants INTEGER DEFAULT 0,
			peak_nodes INTEGER DEFAULT 0,
			peak_storage_gb BIGINT DEFAULT 0,
			peak_artifacts BIGINT DEFAULT 0,
			peak_users INTEGER DEFAULT 0,
			
			-- Usage percentages (computed)
			tenants_usage_percent DECIMAL(5,2),
			nodes_usage_percent DECIMAL(5,2),
			storage_usage_percent DECIMAL(5,2),
			artifacts_usage_percent DECIMAL(5,2),
			
			-- Limit warnings
			tenants_limit_exceeded BOOLEAN DEFAULT false,
			nodes_limit_exceeded BOOLEAN DEFAULT false,
			storage_limit_exceeded BOOLEAN DEFAULT false,
			artifacts_limit_exceeded BOOLEAN DEFAULT false,
			
			-- Timestamps
			last_calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			last_warning_sent_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for license_usage_metrics
		`CREATE INDEX IF NOT EXISTS idx_license_usage_license_id ON license_usage_metrics(license_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_license_usage_unique ON license_usage_metrics(license_id)`,

		// 4. Create license_audit_log table
		`CREATE TABLE IF NOT EXISTS license_audit_log (
			audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			license_id UUID REFERENCES licenses(license_id) ON DELETE CASCADE,
			
			-- Event details
			event_type VARCHAR(50) NOT NULL,
			event_category VARCHAR(50) NOT NULL,
			event_message TEXT,
			
			-- Event context
			feature_code VARCHAR(100),
			user_id UUID REFERENCES users(user_id),
			tenant_id UUID REFERENCES tenants(tenant_id),
			
			-- Event metadata
			old_value JSONB,
			new_value JSONB,
			metadata JSONB DEFAULT '{}',
			
			-- Request context
			ip_address VARCHAR(45),
			user_agent VARCHAR(500),
			
			-- Timestamp
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for license_audit_log
		`CREATE INDEX IF NOT EXISTS idx_license_audit_license_id ON license_audit_log(license_id)`,
		`CREATE INDEX IF NOT EXISTS idx_license_audit_event_type ON license_audit_log(event_type)`,
		`CREATE INDEX IF NOT EXISTS idx_license_audit_feature_code ON license_audit_log(feature_code)`,
		`CREATE INDEX IF NOT EXISTS idx_license_audit_created_at ON license_audit_log(created_at)`,

		// 5. Create license_notifications table
		`CREATE TABLE IF NOT EXISTS license_notifications (
			notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			license_id UUID NOT NULL REFERENCES licenses(license_id) ON DELETE CASCADE,
			
			-- Notification details
			notification_type VARCHAR(50) NOT NULL,
			severity VARCHAR(20) NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
			title VARCHAR(255) NOT NULL,
			message TEXT NOT NULL,
			
			-- Notification status
			status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed', 'dismissed')),
			sent_at TIMESTAMP,
			dismissed_at TIMESTAMP,
			dismissed_by UUID REFERENCES users(user_id),
			
			-- Delivery channels
			email_sent BOOLEAN DEFAULT false,
			ui_displayed BOOLEAN DEFAULT false,
			webhook_sent BOOLEAN DEFAULT false,
			
			-- Metadata
			metadata JSONB DEFAULT '{}',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Indexes for license_notifications
		`CREATE INDEX IF NOT EXISTS idx_license_notifications_license_id ON license_notifications(license_id)`,
		`CREATE INDEX IF NOT EXISTS idx_license_notifications_status ON license_notifications(status)`,
		`CREATE INDEX IF NOT EXISTS idx_license_notifications_type ON license_notifications(notification_type)`,
		// One notification per event: a dedupe key stops every refresh (and every
		// replica) from inserting the same warning again.
		`ALTER TABLE license_notifications ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(120)`,
		`DELETE FROM license_notifications a USING license_notifications b
			WHERE a.dedupe_key IS NULL AND b.dedupe_key IS NULL
			AND a.notification_type IN ('expiry_warning', 'license_expired', 'limit_warning')
			AND a.license_id = b.license_id AND a.notification_type = b.notification_type
			AND a.title = b.title AND a.created_at < b.created_at`,
		`CREATE UNIQUE INDEX IF NOT EXISTS uq_license_notifications_dedupe
			ON license_notifications(license_id, dedupe_key) WHERE dedupe_key IS NOT NULL`,

		// 6. Insert default license features
		`INSERT INTO license_features (feature_code, feature_name, feature_category, description, available_in_community, available_in_professional, available_in_enterprise, available_in_ultimate) VALUES
		('external_kms', 'External Key Management System', 'security', 'Integration with AWS KMS, Azure Key Vault, HashiCorp Vault', false, false, true, true),
		('sso', 'Single Sign-On (SSO)', 'security', 'SAML, OIDC, OAuth2 authentication', false, true, true, true),
		('mfa', 'Multi-Factor Authentication', 'security', 'TOTP, WebAuthn, SMS-based MFA', false, true, true, true),
		('signature_verification', 'Artifact Signature Verification', 'security', 'Cosign, PGP, Sigstore verification', true, true, true, true),
	('artifact_signing', 'Artifact Signing', 'security', 'Sign artifacts with cryptographic signatures', false, true, true, true),
	('rbac', 'Role-Based Access Control', 'security', 'Fine-grained permission management', true, true, true, true),
	('scim_provisioning', 'SCIM User Provisioning', 'security', 'Automated user provisioning via SCIM', false, false, true, true),
	('ha_replication', 'High Availability Replication', 'infrastructure', 'Multi-node replication and failover', false, false, true, true),
	('geo_replication', 'Geo-Distributed Replication', 'infrastructure', 'Cross-region artifact replication', false, false, false, true),
	('load_balancing', 'Advanced Load Balancing', 'infrastructure', 'Intelligent request distribution', false, true, true, true),
	('auto_scaling', 'Auto-Scaling', 'infrastructure', 'Automatic resource scaling', false, false, true, true),
	('audit_logging', 'Advanced Audit Logging', 'compliance', 'Tamper-evident audit logs', true, true, true, true),
	('audit_logs', 'Audit Logs', 'compliance', 'Comprehensive audit trail', true, true, true, true),
	('compliance_reports', 'Compliance Reporting', 'compliance', 'GDPR, SOC2, HIPAA reports', false, false, true, true),
	('data_retention', 'Data Retention Policies', 'compliance', 'Automated data retention management', false, true, true, true),
	('data_erasure', 'Data Erasure', 'compliance', 'Secure data deletion and erasure', false, false, true, true),
	('encryption_at_rest', 'Encryption at Rest', 'compliance', 'AES-256 encryption for stored data', true, true, true, true),
	('encryption_policies', 'Encryption Policies', 'security', 'Configurable encryption policies', false, false, true, true),
	('webhook_integration', 'Webhook Integration', 'integration', 'Custom webhook endpoints', true, true, true, true),
	('api_rate_limiting', 'API Rate Limiting', 'integration', 'Configurable API rate limits', false, true, true, true),
	('api_access', 'API Access', 'integration', 'Full REST API access', true, true, true, true),
	('custom_workflows', 'Custom Workflows', 'integration', 'Automated workflow engine', false, false, true, true),
	('artifact_scanning', 'Security Scanning', 'integration', 'Vulnerability and malware scanning', true, true, true, true),
	('air_gapped_mode', 'Air-Gapped Deployment', 'infrastructure', 'Fully offline operation mode', false, false, false, true),
	('multi_tenancy', 'Multi-Tenancy', 'infrastructure', 'Isolated tenant environments', true, true, true, true),
	('backup_restore', 'Backup & Restore', 'infrastructure', 'Automated backup and recovery', true, true, true, true),
	('disaster_recovery', 'Disaster Recovery', 'infrastructure', 'Cross-region DR capabilities', false, false, false, true),
	('federation', 'Federation', 'infrastructure', 'Cross-region federation', false, false, false, true),
	('threat_intelligence', 'Threat Intelligence', 'security', 'MITRE ATT&CK, CVE intelligence', false, true, true, true),
	('evidence_export', 'Evidence Export', 'compliance', 'Forensic evidence collection', false, false, false, true)
	ON CONFLICT (feature_code) DO NOTHING`,

		// Keep the catalog in step with the compiled-in tier table
		// (internal/license/entitlements.go), which is what is enforced.
		`INSERT INTO license_features (feature_code, feature_name, feature_category, description, available_in_community, available_in_professional, available_in_enterprise, available_in_ultimate) VALUES
	('policy_gates', 'Policy Gates', 'security', 'Manage policies that block artifacts on CVEs or licenses', false, true, true, true),
	('saml_sso', 'SAML Single Sign-On', 'identity', 'SAML 2.0 identity providers (OIDC is free)', false, true, true, true)
	ON CONFLICT (feature_code) DO NOTHING`,
		`UPDATE license_features SET
			available_in_community = false,
			available_in_professional = feature_code IN ('policy_gates','saml_sso'),
			available_in_enterprise = feature_code IN ('policy_gates','saml_sso','ha_replication','geo_replication','air_gapped_mode','scim_provisioning','compliance_reports','external_kms'),
			available_in_ultimate = true,
			updated_at = CURRENT_TIMESTAMP
		WHERE feature_code IN ('policy_gates','saml_sso','ha_replication','geo_replication','air_gapped_mode','scim_provisioning','compliance_reports','external_kms','federation','evidence_export')
		AND (available_in_community OR available_in_professional <> (feature_code IN ('policy_gates','saml_sso'))
			OR available_in_enterprise <> (feature_code IN ('policy_gates','saml_sso','ha_replication','geo_replication','air_gapped_mode','scim_provisioning','compliance_reports','external_kms')) OR NOT available_in_ultimate)`,
		// Security and legal-obligation features are free in every edition
		`UPDATE license_features SET available_in_community = true, available_in_professional = true,
			available_in_enterprise = true, available_in_ultimate = true, updated_at = CURRENT_TIMESTAMP
		WHERE feature_code IN ('artifact_signing','signature_verification','encryption_policies','encryption_at_rest','data_erasure')
		AND NOT (available_in_community AND available_in_professional AND available_in_enterprise AND available_in_ultimate)`,

		// 8. Create views for license management
		`CREATE OR REPLACE VIEW active_licenses_with_usage AS
		SELECT 
			l.license_id,
			l.license_key,
			l.customer_name,
			l.deployment_scope,
			l.feature_tier,
			l.status,
			l.issued_at,
			l.expires_at,
			l.max_tenants,
			l.max_nodes,
			l.max_storage_gb,
			l.max_artifacts,
			m.current_tenants,
			m.current_nodes,
			m.current_storage_gb,
			m.current_artifacts,
			m.tenants_usage_percent,
			m.nodes_usage_percent,
			m.storage_usage_percent,
			m.artifacts_usage_percent,
			m.tenants_limit_exceeded,
			m.nodes_limit_exceeded,
			m.storage_limit_exceeded,
			m.artifacts_limit_exceeded,
			EXTRACT(DAY FROM (l.expires_at - CURRENT_TIMESTAMP)) AS days_until_expiry,
			CASE 
				WHEN l.expires_at < CURRENT_TIMESTAMP THEN 'expired'
				WHEN l.expires_at < CURRENT_TIMESTAMP + INTERVAL '7 days' THEN 'expiring_soon'
				WHEN l.expires_at < CURRENT_TIMESTAMP + INTERVAL '30 days' THEN 'expiring_this_month'
				ELSE 'active'
			END AS expiry_status
		FROM licenses l
		LEFT JOIN license_usage_metrics m ON l.license_id = m.license_id
		WHERE l.status IN ('active', 'expired')`,

		`CREATE OR REPLACE VIEW feature_availability_matrix AS
		SELECT 
			feature_code,
			feature_name,
			feature_category,
			available_in_community,
			available_in_professional,
			available_in_enterprise,
			available_in_ultimate,
			enabled,
			deprecated
		FROM license_features
		ORDER BY feature_category, feature_name`,

		// ============================================
		// MIGRATION 000040: ACCOUNT LOCKOUT AUDIT
		// ============================================
		// Purpose: Add audit table for account lockout events
		// Related: INC-003 Account Lockout System

		// Account lockout events table
		`CREATE TABLE IF NOT EXISTS account_lockout_events (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			username VARCHAR(255) NOT NULL,
			tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			
			locked_at TIMESTAMP NOT NULL DEFAULT NOW(),
			unlocked_at TIMESTAMP,
			unlock_reason VARCHAR(50),
			unlocked_by_user_id UUID REFERENCES users(user_id) ON DELETE SET NULL,
			
			failed_attempt_count INT NOT NULL DEFAULT 0,
			lockout_duration_seconds INT NOT NULL DEFAULT 900,
			
			ip_address INET,
			user_agent TEXT,
			request_path VARCHAR(500),
			
			created_at TIMESTAMP NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMP NOT NULL DEFAULT NOW()
		)`,

		// Indexes for account_lockout_events
		`CREATE INDEX IF NOT EXISTS idx_lockout_username ON account_lockout_events(username)`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_locked_at ON account_lockout_events(locked_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_user_id ON account_lockout_events(user_id) WHERE user_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_tenant_id ON account_lockout_events(tenant_id) WHERE tenant_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_ip_address ON account_lockout_events(ip_address) WHERE ip_address IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_unlocked ON account_lockout_events(unlocked_at) WHERE unlocked_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_lockout_ip_locked_at ON account_lockout_events(ip_address, locked_at DESC) WHERE ip_address IS NOT NULL`,

		// View: Currently locked accounts
		`CREATE OR REPLACE VIEW currently_locked_accounts AS
		SELECT 
			id,
			username,
			user_id,
			tenant_id,
			locked_at,
			failed_attempt_count,
			ip_address,
			EXTRACT(EPOCH FROM (NOW() - locked_at))::INT AS locked_for_seconds,
			lockout_duration_seconds,
			GREATEST(0, lockout_duration_seconds - EXTRACT(EPOCH FROM (NOW() - locked_at))::INT) AS remaining_lockout_seconds
		FROM account_lockout_events
		WHERE unlocked_at IS NULL
		  AND locked_at > NOW() - INTERVAL '1 hour'
		ORDER BY locked_at DESC`,

		// View: Lockout statistics by user
		`CREATE OR REPLACE VIEW lockout_statistics_by_user AS
		SELECT 
			username,
			user_id,
			tenant_id,
			COUNT(*) AS total_lockouts,
			MAX(locked_at) AS last_lockout_at,
			SUM(failed_attempt_count) AS total_failed_attempts,
			COUNT(DISTINCT ip_address) AS unique_ip_addresses,
			COUNT(*) FILTER (WHERE unlocked_at IS NULL) AS currently_locked_count,
			COUNT(*) FILTER (WHERE unlock_reason = 'admin_manual') AS admin_unlocked_count,
			AVG(EXTRACT(EPOCH FROM (COALESCE(unlocked_at, NOW()) - locked_at))) AS avg_lockout_duration_seconds
		FROM account_lockout_events
		WHERE locked_at > NOW() - INTERVAL '30 days'
		GROUP BY username, user_id, tenant_id
		ORDER BY total_lockouts DESC`,

		// View: Suspicious lockout IPs
		`CREATE OR REPLACE VIEW suspicious_lockout_ips AS
		SELECT 
			ip_address,
			COUNT(DISTINCT username) AS affected_usernames,
			COUNT(*) AS total_lockouts,
			MIN(locked_at) AS first_lockout_at,
			MAX(locked_at) AS last_lockout_at,
			ARRAY_AGG(DISTINCT username) AS usernames,
			COUNT(*) FILTER (WHERE locked_at > NOW() - INTERVAL '1 hour') AS lockouts_last_hour
		FROM account_lockout_events
		WHERE ip_address IS NOT NULL
		  AND locked_at > NOW() - INTERVAL '7 days'
		GROUP BY ip_address
		HAVING COUNT(DISTINCT username) >= 3
		ORDER BY total_lockouts DESC`,

		// Function: Cleanup expired lockouts
		`CREATE OR REPLACE FUNCTION cleanup_expired_lockouts()
		RETURNS INTEGER
		LANGUAGE plpgsql
		AS $$
		DECLARE
			updated_count INTEGER;
		BEGIN
			UPDATE account_lockout_events
			SET 
				unlocked_at = locked_at + (lockout_duration_seconds || ' seconds')::INTERVAL,
				unlock_reason = 'auto_expire',
				updated_at = NOW()
			WHERE unlocked_at IS NULL
			  AND locked_at + (lockout_duration_seconds || ' seconds')::INTERVAL < NOW();
			
			GET DIAGNOSTICS updated_count = ROW_COUNT;
			RETURN updated_count;
		END;
		$$`,

		// Function: Update lockout timestamp trigger
		`CREATE OR REPLACE FUNCTION update_lockout_updated_at()
		RETURNS TRIGGER
		LANGUAGE plpgsql
		AS $$
		BEGIN
			NEW.updated_at = NOW();
			RETURN NEW;
		END;
		$$`,

		// Trigger: Auto-update timestamp on account_lockout_events
		`DROP TRIGGER IF EXISTS trigger_lockout_updated_at ON account_lockout_events`,
		`CREATE TRIGGER trigger_lockout_updated_at
		BEFORE UPDATE ON account_lockout_events
		FOR EACH ROW
		EXECUTE FUNCTION update_lockout_updated_at()`,

		// ============================================
		// DEFAULT DATA: TENANT, ROLES & PERMISSIONS
		// ============================================

		// Insert default tenant (if not exists)
		`INSERT INTO tenants (tenant_id, name, slug, description, contact_email, plan, max_users, max_repositories)
		VALUES (
			'00000000-0000-0000-0000-000000000001',
			'Default Tenant',
			'default',
			'Default multi-tenant organization',
			'admin@securestor.local',
			'enterprise',
			10000,
			10000
		)
		ON CONFLICT (tenant_id) DO NOTHING`,

		// Insert default system roles
		`INSERT INTO roles (role_id, tenant_id, name, display_name, description, is_system_role)
		VALUES
			('10000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001', 'admin', 'Administrator', 'Full system access with all permissions', true),
			('10000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001', 'developer', 'Developer', 'Can manage artifacts and view security scans', true),
			('10000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000001', 'auditor', 'Auditor', 'Read-only access to compliance and audit logs', true),
			('10000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000001', 'viewer', 'Viewer', 'Read-only access to artifacts and repositories', true),
			('10000000-0000-0000-0000-000000000005', '00000000-0000-0000-0000-000000000001', 'security_admin', 'Security Administrator', 'Manages security policies and compliance', true),
			('10000000-0000-0000-0000-000000000006', '00000000-0000-0000-0000-000000000001', 'artifact_admin', 'Artifact Administrator', 'Full artifact management capabilities', true)
		ON CONFLICT (tenant_id, name) DO NOTHING`,

		// Insert default permissions
		`INSERT INTO permissions (permission_id, tenant_id, name, resource, action, description)
		VALUES
			-- Artifact permissions
			('20000000-0000-0000-0000-000000000001', '00000000-0000-0000-0000-000000000001', 'artifacts:read', 'artifacts', 'read', 'View artifacts'),
			('20000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001', 'artifacts:write', 'artifacts', 'write', 'Upload and modify artifacts'),
			('20000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000001', 'artifacts:delete', 'artifacts', 'delete', 'Delete artifacts'),
			('20000000-0000-0000-0000-000000000004', '00000000-0000-0000-0000-000000000001', 'artifacts:admin', 'artifacts', 'admin', 'Full artifact administration'),
			
			-- Repository permissions
			('20000000-0000-0000-0000-000000000011', '00000000-0000-0000-0000-000000000001', 'repositories:read', 'repositories', 'read', 'View repositories'),
			('20000000-0000-0000-0000-000000000012', '00000000-0000-0000-0000-000000000001', 'repositories:write', 'repositories', 'write', 'Create and modify repositories'),
			('20000000-0000-0000-0000-000000000013', '00000000-0000-0000-0000-000000000001', 'repositories:delete', 'repositories', 'delete', 'Delete repositories'),
			('20000000-0000-0000-0000-000000000014', '00000000-0000-0000-0000-000000000001', 'repositories:admin', 'repositories', 'admin', 'Full repository administration'),
			
			-- Scan permissions
			('20000000-0000-0000-0000-000000000021', '00000000-0000-0000-0000-000000000001', 'scans:read', 'scans', 'read', 'View security scan results'),
			('20000000-0000-0000-0000-000000000022', '00000000-0000-0000-0000-000000000001', 'scans:write', 'scans', 'write', 'Execute security scans'),
			('20000000-0000-0000-0000-000000000023', '00000000-0000-0000-0000-000000000001', 'scans:delete', 'scans', 'delete', 'Delete scan results'),
			('20000000-0000-0000-0000-000000000024', '00000000-0000-0000-0000-000000000001', 'scans:admin', 'scans', 'admin', 'Full scan administration'),
			
			-- Policy permissions
			('20000000-0000-0000-0000-000000000031', '00000000-0000-0000-0000-000000000001', 'policies:read', 'policies', 'read', 'View security policies'),
			('20000000-0000-0000-0000-000000000032', '00000000-0000-0000-0000-000000000001', 'policies:write', 'policies', 'write', 'Create and modify policies'),
			('20000000-0000-0000-0000-000000000033', '00000000-0000-0000-0000-000000000001', 'policies:delete', 'policies', 'delete', 'Delete policies'),
			('20000000-0000-0000-0000-000000000034', '00000000-0000-0000-0000-000000000001', 'policies:admin', 'policies', 'admin', 'Full policy administration'),
			
			-- Compliance permissions
			('20000000-0000-0000-0000-000000000041', '00000000-0000-0000-0000-000000000001', 'compliance:read', 'compliance', 'read', 'View compliance reports'),
			('20000000-0000-0000-0000-000000000042', '00000000-0000-0000-0000-000000000001', 'compliance:write', 'compliance', 'write', 'Create compliance reports'),
			('20000000-0000-0000-0000-000000000043', '00000000-0000-0000-0000-000000000001', 'compliance:audit', 'compliance', 'audit', 'Audit compliance activities'),
			('20000000-0000-0000-0000-000000000044', '00000000-0000-0000-0000-000000000001', 'compliance:admin', 'compliance', 'admin', 'Full compliance administration'),
			
			-- User management permissions
			('20000000-0000-0000-0000-000000000051', '00000000-0000-0000-0000-000000000001', 'users:read', 'users', 'read', 'View users'),
			('20000000-0000-0000-0000-000000000052', '00000000-0000-0000-0000-000000000001', 'users:write', 'users', 'write', 'Create and modify users'),
			('20000000-0000-0000-0000-000000000053', '00000000-0000-0000-0000-000000000001', 'users:delete', 'users', 'delete', 'Delete users'),
			('20000000-0000-0000-0000-000000000054', '00000000-0000-0000-0000-000000000001', 'users:admin', 'users', 'admin', 'Full user administration'),
			
			-- Role management permissions
			('20000000-0000-0000-0000-000000000061', '00000000-0000-0000-0000-000000000001', 'roles:read', 'roles', 'read', 'View roles'),
			('20000000-0000-0000-0000-000000000062', '00000000-0000-0000-0000-000000000001', 'roles:write', 'roles', 'write', 'Create and modify roles'),
			('20000000-0000-0000-0000-000000000063', '00000000-0000-0000-0000-000000000001', 'roles:delete', 'roles', 'delete', 'Delete roles'),
			('20000000-0000-0000-0000-000000000064', '00000000-0000-0000-0000-000000000001', 'roles:admin', 'roles', 'admin', 'Full role administration'),
			
			-- Audit log permissions
			('20000000-0000-0000-0000-000000000071', '00000000-0000-0000-0000-000000000001', 'audit:read', 'audit', 'read', 'View audit logs'),
			('20000000-0000-0000-0000-000000000072', '00000000-0000-0000-0000-000000000001', 'audit:write', 'audit', 'write', 'Create audit entries'),
			('20000000-0000-0000-0000-000000000073', '00000000-0000-0000-0000-000000000001', 'audit:admin', 'audit', 'admin', 'Full audit administration'),
			
			-- System settings permissions
			('20000000-0000-0000-0000-000000000081', '00000000-0000-0000-0000-000000000001', 'system:read', 'system', 'read', 'View system settings'),
			('20000000-0000-0000-0000-000000000082', '00000000-0000-0000-0000-000000000001', 'system:write', 'system', 'write', 'Modify system settings'),
			('20000000-0000-0000-0000-000000000083', '00000000-0000-0000-0000-000000000001', 'system:admin', 'system', 'admin', 'Full system administration')
		ON CONFLICT (tenant_id, resource, action) DO NOTHING`,

		// Map permissions to admin role (all permissions)
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000001',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Map permissions to developer role
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000002',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		  AND resource IN ('artifacts', 'repositories', 'scans')
		  AND action IN ('read', 'write')
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Map permissions to auditor role
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000003',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		  AND action IN ('read', 'audit')
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Map permissions to viewer role
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000004',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		  AND action = 'read'
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Map permissions to security_admin role
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000005',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		  AND resource IN ('policies', 'compliance', 'scans', 'audit')
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Map permissions to artifact_admin role
		`INSERT INTO role_permissions (tenant_id, role_id, permission_id)
		SELECT 
			'00000000-0000-0000-0000-000000000001',
			'10000000-0000-0000-0000-000000000006',
			permission_id
		FROM permissions
		WHERE tenant_id = '00000000-0000-0000-0000-000000000001'
		  AND resource IN ('artifacts', 'repositories')
		ON CONFLICT (tenant_id, role_id, permission_id) DO NOTHING`,

		// Migration 043: Tenant Settings Templates System
		`CREATE TABLE IF NOT EXISTS tenant_settings_templates (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			name VARCHAR(255) NOT NULL,
			description TEXT,
			category VARCHAR(100) NOT NULL,
			industry VARCHAR(100) DEFAULT 'general',
			settings JSONB NOT NULL DEFAULT '{}'::jsonb,
			metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
			is_built_in BOOLEAN DEFAULT false,
			is_public BOOLEAN DEFAULT false,
			created_by UUID REFERENCES tenants(tenant_id) ON DELETE SET NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		`CREATE INDEX IF NOT EXISTS idx_tenant_settings_templates_category ON tenant_settings_templates(category)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_settings_templates_industry ON tenant_settings_templates(industry)`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_settings_templates_public ON tenant_settings_templates(is_public) WHERE is_public = true`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_settings_templates_created_by ON tenant_settings_templates(created_by) WHERE created_by IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_tenant_settings_templates_settings ON tenant_settings_templates USING GIN (settings)`,

		`CREATE OR REPLACE FUNCTION update_tenant_settings_templates_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
			NEW.updated_at = CURRENT_TIMESTAMP;
			RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DROP TRIGGER IF EXISTS tenant_settings_templates_updated_at_trigger ON tenant_settings_templates`,

		`CREATE TRIGGER tenant_settings_templates_updated_at_trigger
			BEFORE UPDATE ON tenant_settings_templates
			FOR EACH ROW
			EXECUTE FUNCTION update_tenant_settings_templates_updated_at()`,

		`-- Create settings_changes_history table for audit trail
		CREATE TABLE IF NOT EXISTS tenant_settings_changes_history (
			id BIGSERIAL PRIMARY KEY,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			changed_by UUID,
			change_type VARCHAR(50) NOT NULL,
			section VARCHAR(100),
			old_settings JSONB,
			new_settings JSONB,
			diff JSONB,
			template_id UUID REFERENCES tenant_settings_templates(id),
			change_reason TEXT,
			ip_address INET,
			user_agent TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			version BIGINT
		);

		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_tenant_id ON tenant_settings_changes_history(tenant_id);
		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_changed_by ON tenant_settings_changes_history(changed_by);
		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_change_type ON tenant_settings_changes_history(change_type);
		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_section ON tenant_settings_changes_history(section);
		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_created_at ON tenant_settings_changes_history(created_at);
		CREATE INDEX IF NOT EXISTS idx_settings_changes_history_template_id ON tenant_settings_changes_history(template_id) WHERE template_id IS NOT NULL;`,

		`-- Function to log settings changes
		CREATE OR REPLACE FUNCTION log_settings_change(
			p_tenant_id UUID,
			p_changed_by UUID,
			p_change_type VARCHAR,
			p_section VARCHAR,
			p_old_settings JSONB,
			p_new_settings JSONB,
			p_template_id UUID DEFAULT NULL,
			p_change_reason TEXT DEFAULT NULL,
			p_ip_address INET DEFAULT NULL,
			p_user_agent TEXT DEFAULT NULL
		) RETURNS BIGINT AS $$
		DECLARE
			v_change_id BIGINT;
			v_diff JSONB;
		BEGIN
			v_diff := jsonb_build_object(
				'added', COALESCE(p_new_settings, '{}'::jsonb) - COALESCE(p_old_settings, '{}'::jsonb),
				'removed', COALESCE(p_old_settings, '{}'::jsonb) - COALESCE(p_new_settings, '{}'::jsonb),
				'modified', p_new_settings
			);

			INSERT INTO tenant_settings_changes_history (
				tenant_id, changed_by, change_type, section, 
				old_settings, new_settings, diff, template_id, 
				change_reason, ip_address, user_agent
			) VALUES (
				p_tenant_id, p_changed_by, p_change_type, p_section,
				p_old_settings, p_new_settings, v_diff, p_template_id,
				p_change_reason, p_ip_address, p_user_agent
			) RETURNING id INTO v_change_id;

			RETURN v_change_id;
		END;
		$$ LANGUAGE plpgsql;`,

		`-- Function to get settings change history for a tenant
		CREATE OR REPLACE FUNCTION get_settings_change_history(
			p_tenant_id UUID,
			p_limit INTEGER DEFAULT 100,
			p_offset INTEGER DEFAULT 0
		) RETURNS TABLE (
			id BIGINT,
			changed_by UUID,
			change_type VARCHAR,
			section VARCHAR,
			diff JSONB,
			template_id UUID,
			change_reason TEXT,
			created_at TIMESTAMP
		) AS $$
		BEGIN
			RETURN QUERY
			SELECT 
				h.id,
				h.changed_by,
				h.change_type,
				h.section,
				h.diff,
				h.template_id,
				h.change_reason,
				h.created_at
			FROM tenant_settings_changes_history h
			WHERE h.tenant_id = p_tenant_id
			ORDER BY h.created_at DESC
			LIMIT p_limit
			OFFSET p_offset;
		END;
		$$ LANGUAGE plpgsql;`,

		`-- Function to rollback settings to a previous state
		CREATE OR REPLACE FUNCTION rollback_settings(
			p_tenant_id UUID,
			p_history_id BIGINT
		) RETURNS JSONB AS $$
		DECLARE
			v_old_settings JSONB;
		BEGIN
			SELECT old_settings INTO v_old_settings
			FROM tenant_settings_changes_history
			WHERE id = p_history_id AND tenant_id = p_tenant_id;

			IF v_old_settings IS NULL THEN
				RAISE EXCEPTION 'History record not found';
			END IF;

			UPDATE tenants
			SET settings = v_old_settings, updated_at = CURRENT_TIMESTAMP
			WHERE tenant_id = p_tenant_id;

			PERFORM log_settings_change(
				p_tenant_id,
				NULL,
				'rollback',
				NULL,
				NULL,
				v_old_settings,
				NULL,
				'Rolled back to history ID: ' || p_history_id,
				NULL,
				NULL
			);

			RETURN v_old_settings;
		END;
		$$ LANGUAGE plpgsql;`,

		`-- Create settings validation rules table
		CREATE TABLE IF NOT EXISTS tenant_settings_validation_rules (
			id BIGSERIAL PRIMARY KEY,
			rule_name VARCHAR(255) NOT NULL UNIQUE,
			description TEXT,
			rule_type VARCHAR(50) NOT NULL,
			severity VARCHAR(20) DEFAULT 'error',
			field_path VARCHAR(255),
			validation_logic JSONB NOT NULL,
			error_message TEXT NOT NULL,
			error_code VARCHAR(100) NOT NULL,
			is_active BOOLEAN DEFAULT true,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);

		CREATE INDEX IF NOT EXISTS idx_validation_rules_rule_type ON tenant_settings_validation_rules(rule_type);
		CREATE INDEX IF NOT EXISTS idx_validation_rules_field_path ON tenant_settings_validation_rules(field_path);
		CREATE INDEX IF NOT EXISTS idx_validation_rules_active ON tenant_settings_validation_rules(is_active) WHERE is_active = true;`,

		`-- Seed built-in validation rules
		INSERT INTO tenant_settings_validation_rules 
		(rule_name, description, rule_type, severity, field_path, validation_logic, error_message, error_code) 
		VALUES
		(
			'password_min_length',
			'Password minimum length must be at least 8 characters',
			'field_validation',
			'error',
			'security.password_policy.min_length',
			'{"min": 8, "max": 128}'::jsonb,
			'Password minimum length must be between 8 and 128 characters',
			'INVALID_PASSWORD_LENGTH'
		),
		(
			'session_timeout_range',
			'Session timeout must be between 5 and 1440 minutes',
			'field_validation',
			'error',
			'security.session_timeout_minutes',
			'{"min": 5, "max": 1440}'::jsonb,
			'Session timeout must be between 5 and 1440 minutes',
			'INVALID_SESSION_TIMEOUT'
		),
		(
			'hipaa_requires_mfa',
			'HIPAA compliance requires MFA to be enabled',
			'compliance_check',
			'error',
			'compliance.hipaa_compliance',
			'{"requires": {"security.mfa_required": true}}'::jsonb,
			'MFA must be enabled for HIPAA compliance',
			'HIPAA_REQUIRES_MFA'
		),
		(
			'hipaa_requires_encryption',
			'HIPAA compliance requires encryption at rest',
			'compliance_check',
			'error',
			'compliance.hipaa_compliance',
			'{"requires": {"advanced_security.encryption_settings.encryption_at_rest": true}}'::jsonb,
			'Encryption at rest must be enabled for HIPAA compliance',
			'HIPAA_REQUIRES_ENCRYPTION'
		),
		(
			'sso_disables_self_registration',
			'Self-registration should be disabled when SSO is required',
			'cross_field',
			'warning',
			'security.require_sso',
			'{"when_true_requires": {"user_management.allow_self_registration": false}}'::jsonb,
			'Consider disabling self-registration when SSO is required',
			'SSO_SELF_REGISTRATION_CONFLICT'
		)
		ON CONFLICT (rule_name) DO NOTHING;`,

		`-- Create settings templates access log
		CREATE TABLE IF NOT EXISTS tenant_settings_templates_access_log (
			id BIGSERIAL PRIMARY KEY,
			template_id UUID NOT NULL REFERENCES tenant_settings_templates(id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			action VARCHAR(50) NOT NULL,
			applied_successfully BOOLEAN,
			user_id UUID,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		);

		CREATE INDEX IF NOT EXISTS idx_template_access_log_template_id ON tenant_settings_templates_access_log(template_id);
		CREATE INDEX IF NOT EXISTS idx_template_access_log_tenant_id ON tenant_settings_templates_access_log(tenant_id);
		CREATE INDEX IF NOT EXISTS idx_template_access_log_created_at ON tenant_settings_templates_access_log(created_at);`,

		`-- Function to get most popular templates
		CREATE OR REPLACE FUNCTION get_popular_templates(p_limit INTEGER DEFAULT 10)
		RETURNS TABLE (
			template_id UUID,
			template_name VARCHAR,
			template_category VARCHAR,
			apply_count BIGINT,
			success_rate NUMERIC
		) AS $$
		BEGIN
			RETURN QUERY
			SELECT 
				t.id,
				t.name,
				t.category,
				COUNT(l.id) AS apply_count,
				ROUND(
					(COUNT(l.id) FILTER (WHERE l.applied_successfully = true)::NUMERIC / 
					 NULLIF(COUNT(l.id), 0)) * 100, 
					2
				) AS success_rate
			FROM tenant_settings_templates t
			LEFT JOIN tenant_settings_templates_access_log l ON t.id = l.template_id AND l.action = 'apply'
			WHERE t.is_public = true
			GROUP BY t.id, t.name, t.category
			ORDER BY apply_count DESC
			LIMIT p_limit;
		END;
		$$ LANGUAGE plpgsql;`,

		// Migration 044: User Invites Email Tracking - Enterprise Grade
		`ALTER TABLE user_invites_uuid 
		ADD COLUMN IF NOT EXISTS email_status VARCHAR(50) DEFAULT 'pending',
		ADD COLUMN IF NOT EXISTS email_sent_at TIMESTAMP,
		ADD COLUMN IF NOT EXISTS email_retry_count INTEGER DEFAULT 0,
		ADD COLUMN IF NOT EXISTS last_email_attempt_at TIMESTAMP,
		ADD COLUMN IF NOT EXISTS email_error_message TEXT,
		ADD COLUMN IF NOT EXISTS invite_status VARCHAR(50) DEFAULT 'pending',
		ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMP,
		ADD COLUMN IF NOT EXISTS cancelled_by UUID REFERENCES users(user_id),
		ADD COLUMN IF NOT EXISTS custom_message TEXT,
		ADD COLUMN IF NOT EXISTS email_template VARCHAR(100) DEFAULT 'default',
		ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT NOW()`,

		`CREATE INDEX IF NOT EXISTS idx_user_invites_email_status ON user_invites_uuid(email_status)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_invite_status ON user_invites_uuid(invite_status)`,
		`CREATE INDEX IF NOT EXISTS idx_user_invites_tenant_status ON user_invites_uuid(tenant_id, invite_status)`,

		`CREATE OR REPLACE FUNCTION update_user_invites_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
		    NEW.updated_at = CURRENT_TIMESTAMP;
		    RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DROP TRIGGER IF EXISTS user_invites_updated_at_trigger ON user_invites_uuid`,

		`CREATE TRIGGER user_invites_updated_at_trigger
		    BEFORE UPDATE ON user_invites_uuid
		    FOR EACH ROW
		    EXECUTE FUNCTION update_user_invites_updated_at()`,

		`CREATE TABLE IF NOT EXISTS user_invite_email_logs (
		    log_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    invite_id           UUID NOT NULL REFERENCES user_invites_uuid(invite_id) ON DELETE CASCADE,
		    email_type          VARCHAR(50) NOT NULL,
		    status              VARCHAR(50) NOT NULL,
		    smtp_response       TEXT,
		    error_message       TEXT,
		    sent_by             UUID REFERENCES users(user_id),
		    created_at          TIMESTAMP DEFAULT NOW()
		)`,

		`CREATE INDEX IF NOT EXISTS idx_invite_email_logs_invite ON user_invite_email_logs(invite_id)`,
		`CREATE INDEX IF NOT EXISTS idx_invite_email_logs_status ON user_invite_email_logs(status)`,
		`CREATE INDEX IF NOT EXISTS idx_invite_email_logs_created ON user_invite_email_logs(created_at)`,

		`CREATE OR REPLACE FUNCTION get_invite_statistics(p_tenant_id UUID)
		RETURNS TABLE (
		    total_invites BIGINT,
		    pending_invites BIGINT,
		    sent_invites BIGINT,
		    accepted_invites BIGINT,
		    expired_invites BIGINT,
		    failed_emails BIGINT,
		    avg_acceptance_time INTERVAL
		) AS $$
		BEGIN
		    RETURN QUERY
		    SELECT 
		        COUNT(*) as total_invites,
		        COUNT(*) FILTER (WHERE invite_status = 'pending') as pending_invites,
		        COUNT(*) FILTER (WHERE invite_status = 'sent') as sent_invites,
		        COUNT(*) FILTER (WHERE accepted_at IS NOT NULL) as accepted_invites,
		        COUNT(*) FILTER (WHERE expires_at < NOW() AND accepted_at IS NULL) as expired_invites,
		        COUNT(*) FILTER (WHERE email_status = 'failed') as failed_emails,
		        AVG(accepted_at - created_at) FILTER (WHERE accepted_at IS NOT NULL) as avg_acceptance_time
		    FROM user_invites_uuid
		    WHERE tenant_id = p_tenant_id;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION cleanup_expired_invites(days_old INTEGER DEFAULT 90)
		RETURNS INTEGER AS $$
		DECLARE
		    deleted_count INTEGER;
		BEGIN
		    DELETE FROM user_invites_uuid
		    WHERE expires_at < (NOW() - (days_old || ' days')::INTERVAL)
		    AND accepted_at IS NULL;
		    
		    GET DIAGNOSTICS deleted_count = ROW_COUNT;
		    RETURN deleted_count;
		END;
		$$ LANGUAGE plpgsql`,

		// Migration 045: Tenant-Specific SMTP Configuration - Enterprise Grade
		`CREATE TABLE IF NOT EXISTS tenant_smtp_configurations (
		    config_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
		    smtp_host           VARCHAR(255) NOT NULL,
		    smtp_port           INTEGER NOT NULL DEFAULT 587,
		    smtp_username       VARCHAR(255),
		    smtp_password_enc   TEXT,
		    smtp_encryption     VARCHAR(20) DEFAULT 'tls',
		    from_email          VARCHAR(255) NOT NULL,
		    from_name           VARCHAR(255) DEFAULT 'SecurStor',
		    reply_to_email      VARCHAR(255),
		    provider_type       VARCHAR(50),
		    provider_config     JSONB DEFAULT '{}',
		    is_enabled          BOOLEAN DEFAULT true,
		    is_verified         BOOLEAN DEFAULT false,
		    last_test_at        TIMESTAMP,
		    last_test_status    VARCHAR(50),
		    last_test_error     TEXT,
		    emails_sent         INTEGER DEFAULT 0,
		    last_email_sent_at  TIMESTAMP,
		    created_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		    created_by          UUID REFERENCES users(user_id),
		    updated_at          TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		    updated_by          UUID REFERENCES users(user_id),
		    CONSTRAINT valid_smtp_port CHECK (smtp_port > 0 AND smtp_port <= 65535),
		    CONSTRAINT valid_encryption CHECK (smtp_encryption IN ('tls', 'ssl', 'none')),
		    CONSTRAINT valid_provider CHECK (provider_type IN ('gmail', 'aws_ses', 'sendgrid', 'microsoft365', 'smtp2go', 'mailgun', 'custom', NULL)),
		    CONSTRAINT one_config_per_tenant UNIQUE (tenant_id)
		)`,

		`CREATE INDEX IF NOT EXISTS idx_smtp_config_tenant ON tenant_smtp_configurations(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_config_enabled ON tenant_smtp_configurations(is_enabled) WHERE is_enabled = true`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_config_verified ON tenant_smtp_configurations(is_verified) WHERE is_verified = true`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_config_provider ON tenant_smtp_configurations(provider_type)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_config_created_by ON tenant_smtp_configurations(created_by)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_config_updated_at ON tenant_smtp_configurations(updated_at DESC)`,

		`CREATE TABLE IF NOT EXISTS tenant_smtp_test_log (
		    log_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
		    config_id           UUID NOT NULL REFERENCES tenant_smtp_configurations(config_id) ON DELETE CASCADE,
		    tenant_id           UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
		    test_type           VARCHAR(50) NOT NULL,
		    test_email          VARCHAR(255),
		    test_status         VARCHAR(50) NOT NULL,
		    response_time_ms    INTEGER,
		    smtp_response       TEXT,
		    error_message       TEXT,
		    error_code          VARCHAR(50),
		    tested_by           UUID REFERENCES users(user_id),
		    tested_at           TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
		    ip_address          VARCHAR(45),
		    user_agent          TEXT,
		    CONSTRAINT valid_test_type CHECK (test_type IN ('connection', 'send_test_email')),
		    CONSTRAINT valid_test_status CHECK (test_status IN ('success', 'failed'))
		)`,

		`CREATE INDEX IF NOT EXISTS idx_smtp_test_log_config ON tenant_smtp_test_log(config_id)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_test_log_tenant ON tenant_smtp_test_log(tenant_id)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_test_log_tested_at ON tenant_smtp_test_log(tested_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_smtp_test_log_status ON tenant_smtp_test_log(test_status)`,

		`CREATE OR REPLACE FUNCTION update_smtp_config_updated_at()
		RETURNS TRIGGER AS $$
		BEGIN
		    NEW.updated_at = CURRENT_TIMESTAMP;
		    RETURN NEW;
		END;
		$$ LANGUAGE plpgsql`,

		`DROP TRIGGER IF EXISTS smtp_config_updated_at_trigger ON tenant_smtp_configurations`,

		`CREATE TRIGGER smtp_config_updated_at_trigger
		    BEFORE UPDATE ON tenant_smtp_configurations
		    FOR EACH ROW
		    EXECUTE FUNCTION update_smtp_config_updated_at()`,

		`CREATE OR REPLACE FUNCTION get_tenant_smtp_config(p_tenant_id UUID)
		RETURNS TABLE (
		    config_id UUID,
		    smtp_host VARCHAR,
		    smtp_port INTEGER,
		    smtp_username VARCHAR,
		    smtp_password_enc TEXT,
		    smtp_encryption VARCHAR,
		    from_email VARCHAR,
		    from_name VARCHAR,
		    reply_to_email VARCHAR,
		    provider_type VARCHAR,
		    is_verified BOOLEAN
		) AS $$
		BEGIN
		    RETURN QUERY
		    SELECT 
		        tsc.config_id,
		        tsc.smtp_host,
		        tsc.smtp_port,
		        tsc.smtp_username,
		        tsc.smtp_password_enc,
		        tsc.smtp_encryption,
		        tsc.from_email,
		        tsc.from_name,
		        tsc.reply_to_email,
		        tsc.provider_type,
		        tsc.is_verified
		    FROM tenant_smtp_configurations tsc
		    WHERE tsc.tenant_id = p_tenant_id
		      AND tsc.is_enabled = true
		    LIMIT 1;
		END;
		$$ LANGUAGE plpgsql`,

		`CREATE OR REPLACE FUNCTION get_tenant_smtp_statistics(p_tenant_id UUID)
		RETURNS TABLE (
		    total_emails_sent BIGINT,
		    last_email_sent TIMESTAMP,
		    total_tests INTEGER,
		    successful_tests INTEGER,
		    failed_tests INTEGER,
		    last_test_at TIMESTAMP,
		    is_configured BOOLEAN,
		    is_verified BOOLEAN
		) AS $$
		BEGIN
		    RETURN QUERY
		    SELECT 
		        COALESCE(tsc.emails_sent::BIGINT, 0),
		        tsc.last_email_sent_at,
		        (SELECT COUNT(*)::INTEGER FROM tenant_smtp_test_log WHERE tenant_id = p_tenant_id),
		        (SELECT COUNT(*)::INTEGER FROM tenant_smtp_test_log WHERE tenant_id = p_tenant_id AND test_status = 'success'),
		        (SELECT COUNT(*)::INTEGER FROM tenant_smtp_test_log WHERE tenant_id = p_tenant_id AND test_status = 'failed'),
		        (SELECT MAX(tested_at) FROM tenant_smtp_test_log WHERE tenant_id = p_tenant_id),
		        (tsc.config_id IS NOT NULL),
		        COALESCE(tsc.is_verified, false)
		    FROM tenant_smtp_configurations tsc
		    WHERE tsc.tenant_id = p_tenant_id;
		    
		    IF NOT FOUND THEN
		        RETURN QUERY
		        SELECT 
		            0::BIGINT, NULL::TIMESTAMP, 0::INTEGER, 0::INTEGER, 0::INTEGER, 
		            NULL::TIMESTAMP, false::BOOLEAN, false::BOOLEAN;
		    END IF;
		END;
		$$ LANGUAGE plpgsql`,

		// CRA Art. 14 reporting: actively exploited vulnerabilities and severe incidents.
		// Deadlines are derived from aware_at / corrective_measure_at / the notification submission, not stored.
		`CREATE TABLE IF NOT EXISTS cra_reports (
			report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			kind VARCHAR(40) NOT NULL CHECK (kind IN ('exploited_vulnerability', 'severe_incident')),
			title VARCHAR(255) NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
			cve_id VARCHAR(40),
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE SET NULL,
			aware_at TIMESTAMPTZ NOT NULL,
			corrective_measure_at TIMESTAMPTZ,
			status VARCHAR(20) NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed', 'withdrawn')),
			withdrawn_reason TEXT,
			created_by VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			closed_at TIMESTAMPTZ
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cra_reports_tenant_status ON cra_reports(tenant_id, status, aware_at DESC)`,
		`CREATE TABLE IF NOT EXISTS cra_report_submissions (
			submission_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			report_id UUID NOT NULL REFERENCES cra_reports(report_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			stage VARCHAR(20) NOT NULL CHECK (stage IN ('early_warning', 'notification', 'final_report')),
			submitted_at TIMESTAMPTZ NOT NULL,
			platform_reference VARCHAR(255),
			summary TEXT NOT NULL DEFAULT '',
			submitted_by VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			UNIQUE (report_id, stage)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cra_submissions_report ON cra_report_submissions(report_id)`,

		// Must stay last so every tenant-owned table created above is covered.
		// Phase 5: row-level security backstop for tenant isolation (see rls.go)
		`CREATE TABLE IF NOT EXISTS tenant_rls_config (
			id INT PRIMARY KEY CHECK (id = 1),
			strict BOOLEAN NOT NULL DEFAULT false,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`INSERT INTO tenant_rls_config (id, strict) VALUES (1, false) ON CONFLICT (id) DO NOTHING`,
		// Revocable sessions: tokens carry the user's session version and a
		// unique ID; bumping the version or listing the ID signs them out.
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version BIGINT NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS revoked_tokens (
			jti VARCHAR(64) PRIMARY KEY,
			user_id UUID,
			expires_at TIMESTAMPTZ NOT NULL,
			revoked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			reason VARCHAR(50)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON revoked_tokens(expires_at)`,

		// Invite tokens are stored as SHA-256 hashes. Hash the ones stored in
		// clear text before this change (once: token_hashed marks done rows).
		`ALTER TABLE user_invites_uuid ADD COLUMN IF NOT EXISTS token_hashed BOOLEAN NOT NULL DEFAULT false`,
		`UPDATE user_invites_uuid SET invite_token = encode(sha256(convert_to(invite_token, 'UTF8')), 'hex'), token_hashed = true
			WHERE NOT token_hashed`,

		// Self-service password reset: single-use tokens, stored as SHA-256
		`CREATE TABLE IF NOT EXISTS password_reset_tokens (
			token_hash CHAR(64) PRIMARY KEY,
			user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			expires_at TIMESTAMPTZ NOT NULL,
			used_at TIMESTAMPTZ,
			requested_ip VARCHAR(64),
			used_ip VARCHAR(64),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id, created_at DESC)`,

		// Notification emails waiting for, or done with, delivery (EmailOutbox)
		`CREATE TABLE IF NOT EXISTS email_outbox (
			id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			recipient VARCHAR(320) NOT NULL,
			subject VARCHAR(255) NOT NULL,
			text_body TEXT NOT NULL,
			html_body TEXT NOT NULL,
			kind VARCHAR(100),
			status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'dead')),
			attempts INTEGER NOT NULL DEFAULT 0,
			last_error TEXT,
			next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			sent_at TIMESTAMPTZ
		)`,
		`CREATE INDEX IF NOT EXISTS idx_email_outbox_due ON email_outbox(next_attempt_at) WHERE status = 'pending'`,
		`CREATE INDEX IF NOT EXISTS idx_email_outbox_tenant ON email_outbox(tenant_id, created_at DESC)`,

		// Risk waivers: a justified, time-limited acceptance of one vulnerability for an
		// artifact, a repository or the whole tenant. Waived findings do not count against
		// the download policy. Revoked waivers are kept as a record.
		`CREATE TABLE IF NOT EXISTS vulnerability_waivers (
			waiver_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			vulnerability_id VARCHAR(100) NOT NULL,
			scope VARCHAR(20) NOT NULL CHECK (scope IN ('artifact', 'repository', 'tenant')),
			artifact_id UUID REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			repository_id UUID REFERENCES repositories(repository_id) ON DELETE CASCADE,
			reason TEXT NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			created_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			created_by_name VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			revoked_at TIMESTAMPTZ,
			revoked_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
			revoked_by_name VARCHAR(255),
			revoke_reason TEXT,
			CHECK ((scope = 'artifact') = (artifact_id IS NOT NULL)),
			CHECK ((scope = 'repository') = (repository_id IS NOT NULL))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerability_waivers_active ON vulnerability_waivers(tenant_id, vulnerability_id) WHERE revoked_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerability_waivers_artifact ON vulnerability_waivers(artifact_id) WHERE artifact_id IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_vulnerability_waivers_repository ON vulnerability_waivers(repository_id) WHERE repository_id IS NOT NULL`,
		// A waiver may state that the product is not affected, with an OpenVEX justification
		`ALTER TABLE vulnerability_waivers ADD COLUMN IF NOT EXISTS vex_justification VARCHAR(60)`,
		`CREATE INDEX IF NOT EXISTS idx_security_scans_artifact_finished ON security_scans(tenant_id, artifact_id, (COALESCE(completed_at, created_at)) DESC) WHERE status IN ('completed', 'failed')`,

		// Post-release monitoring (CRA): the CISA Known Exploited Vulnerabilities catalog,
		// artifacts whose latest scan contains one of them, and the background jobs' state.
		// The catalog and job state are public or platform data, so they have no tenant_id.
		`CREATE TABLE IF NOT EXISTS kev_catalog (
			cve_id VARCHAR(50) PRIMARY KEY,
			vendor_project VARCHAR(255),
			product VARCHAR(255),
			vulnerability_name VARCHAR(500),
			short_description TEXT,
			required_action TEXT,
			date_added DATE,
			due_date DATE,
			known_ransomware BOOLEAN NOT NULL DEFAULT false,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
		`CREATE TABLE IF NOT EXISTS monitoring_state (
			job VARCHAR(50) PRIMARY KEY,
			last_run_at TIMESTAMPTZ,
			last_success_at TIMESTAMPTZ,
			last_error TEXT,
			detail JSONB DEFAULT '{}'
		)`,
		`CREATE TABLE IF NOT EXISTS exploited_exposures (
			exposure_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			cve_id VARCHAR(50) NOT NULL,
			components TEXT,
			severity VARCHAR(20),
			status VARCHAR(20) NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'reported', 'dismissed')),
			detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			resolved_at TIMESTAMPTZ,
			cra_report_id UUID REFERENCES cra_reports(report_id) ON DELETE SET NULL,
			dismissed_reason TEXT,
			dismissed_by VARCHAR(255),
			dismissed_at TIMESTAMPTZ,
			UNIQUE (tenant_id, artifact_id, cve_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_exploited_exposures_open ON exploited_exposures(tenant_id, detected_at DESC) WHERE status = 'new' AND resolved_at IS NULL`,

		// Build provenance (in-toto / SLSA) attested for an artifact's exact digest
		`CREATE TABLE IF NOT EXISTS artifact_attestations (
			attestation_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			predicate_type VARCHAR(255) NOT NULL,
			builder_id VARCHAR(500),
			source_uri VARCHAR(1000),
			build_type VARCHAR(500),
			signed BOOLEAN NOT NULL DEFAULT false,
			subject_digest VARCHAR(64) NOT NULL,
			document JSONB NOT NULL,
			document_sha256 VARCHAR(64) NOT NULL,
			created_by VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (artifact_id, document_sha256)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_artifact_attestations_artifact ON artifact_attestations(tenant_id, artifact_id)`,
		// Provenance signatures are verified against the repository's trust settings
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS format VARCHAR(30) NOT NULL DEFAULT 'statement'`,
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS verification_status VARCHAR(20) NOT NULL DEFAULT 'unverified'`,
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS verification_method VARCHAR(50)`,
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS verified_by VARCHAR(500)`,
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS verification_error TEXT`,
		`ALTER TABLE artifact_attestations ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ`,
		`UPDATE artifact_attestations SET verification_status = 'unsigned' WHERE NOT signed AND verification_status = 'unverified'`,
		`UPDATE artifact_attestations SET format = 'dsse' WHERE signed AND format = 'statement'`,
		`ALTER TABLE embedded_trust_policies ADD COLUMN IF NOT EXISTS provenance_public_key TEXT`,
		`ALTER TABLE embedded_trust_policies ADD COLUMN IF NOT EXISTS provenance_identity VARCHAR(500)`,
		`ALTER TABLE embedded_trust_policies ADD COLUMN IF NOT EXISTS provenance_oidc_issuer VARCHAR(500)`,
		// ML-DSA-65 key whose co-signature provenance must also carry (hybrid, post-quantum)
		`ALTER TABLE embedded_trust_policies ADD COLUMN IF NOT EXISTS provenance_pq_public_key TEXT`,

		// Two-step verification (TOTP, RFC 6238). last_used_step refuses a code
		// already used; mfa_policy is the tenant's requirement (off, admins, all).
		`ALTER TABLE user_totp_secrets ADD COLUMN IF NOT EXISTS last_used_step BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE tenants ADD COLUMN IF NOT EXISTS mfa_policy VARCHAR(16)`,
		// Scheduled backup runs (internal/backup): one replica runs each, and
		// health checks read the newest. Platform data: no tenant_id.
		`CREATE TABLE IF NOT EXISTS backup_runs (
			run_id UUID PRIMARY KEY,
			started_at TIMESTAMPTZ NOT NULL,
			finished_at TIMESTAMPTZ,
			status VARCHAR(16) NOT NULL,
			backup_id UUID,
			size_bytes BIGINT,
			host TEXT,
			error TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_backup_runs_started ON backup_runs(started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_user ON mfa_recovery_codes(user_id) WHERE NOT is_used`,

		// CRA products: what the manufacturer places on the market, its category
		// (conformity route), declared support period, releases and the artifacts
		// each release is built from.
		`CREATE TABLE IF NOT EXISTS products (
			product_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			name VARCHAR(200) NOT NULL,
			description TEXT,
			intended_purpose TEXT,
			category VARCHAR(30) NOT NULL DEFAULT 'default'
				CHECK (category IN ('default', 'important_class_i', 'important_class_ii', 'critical')),
			manufacturer VARCHAR(500),
			manufacturer_address TEXT,
			security_contact VARCHAR(500),
			support_period_months INTEGER NOT NULL DEFAULT 60 CHECK (support_period_months BETWEEN 1 AND 600),
			support_justification TEXT,
			created_by VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (tenant_id, name)
		)`,
		`CREATE TABLE IF NOT EXISTS product_releases (
			release_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			product_id UUID NOT NULL REFERENCES products(product_id) ON DELETE CASCADE,
			version VARCHAR(100) NOT NULL,
			status VARCHAR(20) NOT NULL DEFAULT 'released' CHECK (status IN ('planned', 'released', 'withdrawn')),
			released_at DATE,
			support_until DATE,
			notes TEXT,
			created_by VARCHAR(255),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			UNIQUE (product_id, version),
			CHECK (support_until IS NULL OR released_at IS NULL OR support_until >= released_at)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_product_releases_product ON product_releases(tenant_id, product_id)`,
		`CREATE TABLE IF NOT EXISTS product_release_artifacts (
			release_id UUID NOT NULL REFERENCES product_releases(release_id) ON DELETE CASCADE,
			artifact_id UUID NOT NULL REFERENCES artifacts(artifact_id) ON DELETE CASCADE,
			tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
			added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			PRIMARY KEY (release_id, artifact_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_product_release_artifacts_artifact ON product_release_artifacts(tenant_id, artifact_id)`,

		// The table is named with its schema: pg_dump runs this with an empty search path
		`DO $do$ BEGIN EXECUTE format($sql$
		CREATE OR REPLACE FUNCTION app_rls_allows(row_tenant uuid) RETURNS boolean AS $$
			SELECT CASE
				WHEN current_setting('app.bypass_rls', true) = 'on' THEN true
				WHEN row_tenant IS NULL THEN true
				WHEN nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
					THEN row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
				ELSE NOT COALESCE((SELECT strict FROM %I.tenant_rls_config WHERE id = 1), false)
			END
		$$ LANGUAGE sql STABLE $sql$, current_schema()); END $do$`,
		`DO $$
		DECLARE r record;
		BEGIN
			FOR r IN
				SELECT c.table_name FROM information_schema.columns c
				JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name
				WHERE c.table_schema = current_schema() AND c.column_name = 'tenant_id' AND c.data_type = 'uuid'
				  AND t.table_type = 'BASE TABLE' AND c.table_name NOT IN ('tenants', 'tenant_rls_config')
			LOOP
				EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.table_name);
				EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', r.table_name);
				EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', r.table_name);
				EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (app_rls_allows(tenant_id)) WITH CHECK (app_rls_allows(tenant_id))', r.table_name);
			END LOOP;
		END $$`,

		// RLS never applies to superusers, so provide a non-superuser role for production connections
		// (and for the isolation tests): connect as it, or SET ROLE securestor_app, to be bound by the policies.
		`DO $$
		BEGIN
			-- Roles belong to the whole server: another database on it may be migrated
			-- at the same time and create the role between the check and this
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
				BEGIN
					CREATE ROLE securestor_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
				EXCEPTION WHEN duplicate_object OR unique_violation THEN
					NULL;
				END;
			END IF;
			GRANT USAGE ON SCHEMA public TO securestor_app;
			GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO securestor_app;
			GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO securestor_app;
		EXCEPTION WHEN insufficient_privilege THEN
			RAISE NOTICE 'skipping securestor_app role setup: insufficient privileges';
		END $$`,
	}

	return withAuditChain(migrations)
}
