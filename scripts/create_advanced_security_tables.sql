-- Advanced Security Tables for Enterprise Features

-- MFA Devices Table
CREATE TABLE IF NOT EXISTS mfa_devices (
    device_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users_uuid(user_id) ON DELETE CASCADE,
    device_type VARCHAR(20) NOT NULL CHECK (device_type IN ('totp', 'sms', 'email', 'hardware')),
    device_name VARCHAR(100) NOT NULL,
    secret TEXT NOT NULL,
    backup_codes JSONB,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_used TIMESTAMP WITH TIME ZONE,
    
    UNIQUE(tenant_id, user_id, device_name)
);

-- Security Audit Events Table (7-year retention)
CREATE TABLE IF NOT EXISTS security_audit_events (
    event_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID REFERENCES users_uuid(user_id) ON DELETE SET NULL,
    event_type VARCHAR(100) NOT NULL,
    event_category VARCHAR(50) NOT NULL CHECK (event_category IN ('authentication', 'authorization', 'data_access', 'admin', 'security')),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    source VARCHAR(100) NOT NULL,
    target_resource VARCHAR(200),
    ip_address INET,
    user_agent TEXT,
    geo_location JSONB,
    event_data JSONB,
    risk_score DECIMAL(5,2) DEFAULT 0.0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    retention_date TIMESTAMP WITH TIME ZONE NOT NULL
);

-- IP Whitelist Table
CREATE TABLE IF NOT EXISTS ip_whitelist (
    entry_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    ip_address INET NOT NULL,
    description TEXT,
    created_by UUID NOT NULL REFERENCES users_uuid(user_id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at TIMESTAMP WITH TIME ZONE,
    is_active BOOLEAN DEFAULT true
);

-- Compliance Reports Table
CREATE TABLE IF NOT EXISTS compliance_reports (
    report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    report_type VARCHAR(20) NOT NULL CHECK (report_type IN ('SOX', 'GDPR', 'HIPAA', 'SOC2')),
    period VARCHAR(20) NOT NULL,
    start_date TIMESTAMP WITH TIME ZONE NOT NULL,
    end_date TIMESTAMP WITH TIME ZONE NOT NULL,
    compliance_score DECIMAL(5,2) NOT NULL,
    findings JSONB,
    recommendations JSONB,
    generated_by UUID NOT NULL REFERENCES users_uuid(user_id),
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    status VARCHAR(20) DEFAULT 'draft' CHECK (status IN ('draft', 'final', 'archived'))
);

-- SSO Configurations Table
CREATE TABLE IF NOT EXISTS sso_configurations (
    config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    provider VARCHAR(50) NOT NULL CHECK (provider IN ('saml', 'oauth2', 'oidc', 'ldap')),
    provider_name VARCHAR(100) NOT NULL,
    configuration JSONB NOT NULL,
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    UNIQUE(tenant_id, provider_name)
);

-- Security Policies Table
CREATE TABLE IF NOT EXISTS security_policies (
    policy_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    policy_name VARCHAR(100) NOT NULL,
    policy_type VARCHAR(50) NOT NULL CHECK (policy_type IN ('password', 'session', 'access', 'data', 'compliance')),
    policy_rules JSONB NOT NULL,
    is_active BOOLEAN DEFAULT true,
    created_by UUID NOT NULL REFERENCES users_uuid(user_id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    UNIQUE(tenant_id, policy_name)
);

-- Create Indexes for Performance
CREATE INDEX IF NOT EXISTS idx_mfa_devices_tenant_user ON mfa_devices(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_mfa_devices_active ON mfa_devices(tenant_id, is_active);

CREATE INDEX IF NOT EXISTS idx_security_audit_events_tenant ON security_audit_events(tenant_id);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_user ON security_audit_events(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_type ON security_audit_events(tenant_id, event_type);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_severity ON security_audit_events(tenant_id, severity);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_created ON security_audit_events(tenant_id, created_at);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_retention ON security_audit_events(retention_date);

CREATE INDEX IF NOT EXISTS idx_ip_whitelist_tenant ON ip_whitelist(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ip_whitelist_active ON ip_whitelist(tenant_id, is_active);
CREATE INDEX IF NOT EXISTS idx_ip_whitelist_expires ON ip_whitelist(expires_at);

CREATE INDEX IF NOT EXISTS idx_compliance_reports_tenant ON compliance_reports(tenant_id);
CREATE INDEX IF NOT EXISTS idx_compliance_reports_type ON compliance_reports(tenant_id, report_type);
CREATE INDEX IF NOT EXISTS idx_compliance_reports_period ON compliance_reports(tenant_id, start_date, end_date);

CREATE INDEX IF NOT EXISTS idx_sso_configurations_tenant ON sso_configurations(tenant_id);
CREATE INDEX IF NOT EXISTS idx_sso_configurations_active ON sso_configurations(tenant_id, is_active);

CREATE INDEX IF NOT EXISTS idx_security_policies_tenant ON security_policies(tenant_id);
CREATE INDEX IF NOT EXISTS idx_security_policies_type ON security_policies(tenant_id, policy_type);
CREATE INDEX IF NOT EXISTS idx_security_policies_active ON security_policies(tenant_id, is_active);

-- Insert Sample Security Policies
INSERT INTO security_policies (tenant_id, policy_name, policy_type, policy_rules, created_by) 
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    'Enterprise Password Policy',
    'password',
    '{
        "min_length": 12,
        "require_uppercase": true,
        "require_lowercase": true,
        "require_numbers": true,
        "require_symbols": true,
        "max_age_days": 90,
        "history_count": 12,
        "lockout_attempts": 5,
        "lockout_duration_minutes": 30
    }'::JSONB,
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1
ON CONFLICT (tenant_id, policy_name) DO NOTHING;

INSERT INTO security_policies (tenant_id, policy_name, policy_type, policy_rules, created_by)
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    'Enterprise Session Policy',
    'session',
    '{
        "max_session_duration_hours": 8,
        "idle_timeout_minutes": 30,
        "concurrent_sessions_limit": 3,
        "require_mfa": true,
        "ip_binding": true,
        "device_binding": false
    }'::JSONB,
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1
ON CONFLICT (tenant_id, policy_name) DO NOTHING;

INSERT INTO security_policies (tenant_id, policy_name, policy_type, policy_rules, created_by)
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    'Data Classification Policy',
    'data',
    '{
        "classification_levels": ["public", "internal", "confidential", "restricted"],
        "encryption_required": ["confidential", "restricted"],
        "retention_periods": {
            "public": 1095,
            "internal": 2555,
            "confidential": 2555,
            "restricted": 2555
        },
        "access_logging": true,
        "data_loss_prevention": true
    }'::JSONB,
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1
ON CONFLICT (tenant_id, policy_name) DO NOTHING;

-- Insert Sample IP Whitelist Entries
INSERT INTO ip_whitelist (tenant_id, ip_address, description, created_by)
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    '10.0.0.0/8'::INET,
    'Internal corporate network',
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1;

INSERT INTO ip_whitelist (tenant_id, ip_address, description, created_by)
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    '192.168.0.0/16'::INET,
    'Office networks',
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1;

INSERT INTO ip_whitelist (tenant_id, ip_address, description, created_by)
SELECT 
    '550e8400-e29b-41d4-a716-446655440000'::UUID,
    '203.0.113.100'::INET,
    'VPN gateway',
    u.user_id
FROM users_uuid u 
WHERE u.tenant_id = '550e8400-e29b-41d4-a716-446655440000'::UUID 
LIMIT 1;

COMMENT ON TABLE mfa_devices IS 'Multi-factor authentication devices for enterprise security';
COMMENT ON TABLE security_audit_events IS 'Comprehensive security audit trail with 7-year retention';
COMMENT ON TABLE ip_whitelist IS 'IP address whitelist for network-level access control';
COMMENT ON TABLE compliance_reports IS 'Automated compliance reports for SOX, GDPR, HIPAA, SOC2';
COMMENT ON TABLE sso_configurations IS 'Single sign-on configurations for enterprise identity providers';
COMMENT ON TABLE security_policies IS 'Configurable security policies for enterprise governance';
