-- Enterprise Onboarding System Tables

-- Enterprise Onboarding Process Tracking
CREATE TABLE IF NOT EXISTS enterprise_onboarding (
    onboarding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    tenant_name VARCHAR(150) NOT NULL,
    contact_email VARCHAR(150) NOT NULL,
    organization_size VARCHAR(20) CHECK (organization_size IN ('small', 'medium', 'large', 'enterprise')),
    industry VARCHAR(100),
    compliance_requirements TEXT[],
    template_id VARCHAR(50),
    custom_configuration JSONB DEFAULT '{}',
    branding_options JSONB DEFAULT '{}',
    sso_configuration JSONB DEFAULT '[]',
    admin_users JSONB DEFAULT '[]',
    use_bulk_import BOOLEAN DEFAULT false,
    bulk_import_data JSONB DEFAULT '[]',
    status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'in_progress', 'completed', 'failed')),
    current_step VARCHAR(50),
    total_steps INTEGER DEFAULT 10,
    completed_steps INTEGER DEFAULT 0,
    step_details JSONB DEFAULT '{}',
    error_details TEXT,
    started_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    completed_at TIMESTAMP WITH TIME ZONE,
    estimated_time_left INTEGER DEFAULT 30
);

-- Tenant Branding Configuration
CREATE TABLE IF NOT EXISTS tenant_branding (
    branding_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    logo_url TEXT,
    primary_color VARCHAR(7), -- Hex color code
    secondary_color VARCHAR(7), -- Hex color code
    company_name VARCHAR(200),
    custom_domain VARCHAR(255),
    custom_css TEXT,
    favicon_url TEXT,
    theme_settings JSONB DEFAULT '{}',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    
    UNIQUE(tenant_id)
);

-- Onboarding Templates
CREATE TABLE IF NOT EXISTS onboarding_templates (
    template_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    template_name VARCHAR(100) NOT NULL UNIQUE,
    template_key VARCHAR(50) NOT NULL UNIQUE,
    description TEXT,
    category VARCHAR(50) NOT NULL,
    configuration JSONB NOT NULL DEFAULT '{}',
    security_policies JSONB NOT NULL DEFAULT '[]',
    compliance_settings JSONB NOT NULL DEFAULT '{}',
    branding_settings JSONB NOT NULL DEFAULT '{}',
    sso_providers JSONB NOT NULL DEFAULT '[]',
    is_active BOOLEAN DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Bulk Import Jobs
CREATE TABLE IF NOT EXISTS bulk_import_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    onboarding_id UUID REFERENCES enterprise_onboarding(onboarding_id),
    job_name VARCHAR(100) NOT NULL,
    import_type VARCHAR(20) NOT NULL CHECK (import_type IN ('users', 'groups', 'policies')),
    file_name VARCHAR(255),
    total_records INTEGER DEFAULT 0,
    processed_records INTEGER DEFAULT 0,
    successful_records INTEGER DEFAULT 0,
    failed_records INTEGER DEFAULT 0,
    status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'completed', 'failed')),
    error_summary JSONB DEFAULT '{}',
    started_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    completed_at TIMESTAMP WITH TIME ZONE,
    created_by UUID NOT NULL REFERENCES users_uuid(user_id)
);

-- Bulk Import Results
CREATE TABLE IF NOT EXISTS bulk_import_results (
    result_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL REFERENCES bulk_import_jobs(job_id) ON DELETE CASCADE,
    record_number INTEGER NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('success', 'failed', 'skipped')),
    record_data JSONB NOT NULL,
    error_message TEXT,
    created_record_id UUID, -- Reference to created user/group/policy
    processed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Onboarding Notifications
CREATE TABLE IF NOT EXISTS onboarding_notifications (
    notification_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    onboarding_id UUID NOT NULL REFERENCES enterprise_onboarding(onboarding_id) ON DELETE CASCADE,
    notification_type VARCHAR(50) NOT NULL,
    recipient_email VARCHAR(150) NOT NULL,
    subject VARCHAR(200) NOT NULL,
    message TEXT NOT NULL,
    status VARCHAR(20) DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    sent_at TIMESTAMP WITH TIME ZONE,
    error_message TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Tenant Provisioning History
CREATE TABLE IF NOT EXISTS tenant_provisioning_history (
    history_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    onboarding_id UUID REFERENCES enterprise_onboarding(onboarding_id),
    action_type VARCHAR(50) NOT NULL,
    action_details JSONB NOT NULL DEFAULT '{}',
    performed_by VARCHAR(100) NOT NULL, -- system, admin, or user ID
    performed_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    status VARCHAR(20) NOT NULL CHECK (status IN ('success', 'failed', 'partial'))
);

-- Create Indexes for Performance
CREATE INDEX IF NOT EXISTS idx_enterprise_onboarding_tenant ON enterprise_onboarding(tenant_id);
CREATE INDEX IF NOT EXISTS idx_enterprise_onboarding_status ON enterprise_onboarding(status);
CREATE INDEX IF NOT EXISTS idx_enterprise_onboarding_started ON enterprise_onboarding(started_at);

CREATE INDEX IF NOT EXISTS idx_tenant_branding_tenant ON tenant_branding(tenant_id);

CREATE INDEX IF NOT EXISTS idx_onboarding_templates_category ON onboarding_templates(category);
CREATE INDEX IF NOT EXISTS idx_onboarding_templates_active ON onboarding_templates(is_active);

CREATE INDEX IF NOT EXISTS idx_bulk_import_jobs_tenant ON bulk_import_jobs(tenant_id);
CREATE INDEX IF NOT EXISTS idx_bulk_import_jobs_onboarding ON bulk_import_jobs(onboarding_id);
CREATE INDEX IF NOT EXISTS idx_bulk_import_jobs_status ON bulk_import_jobs(status);

CREATE INDEX IF NOT EXISTS idx_bulk_import_results_job ON bulk_import_results(job_id);
CREATE INDEX IF NOT EXISTS idx_bulk_import_results_status ON bulk_import_results(status);

CREATE INDEX IF NOT EXISTS idx_onboarding_notifications_onboarding ON onboarding_notifications(onboarding_id);
CREATE INDEX IF NOT EXISTS idx_onboarding_notifications_status ON onboarding_notifications(status);

CREATE INDEX IF NOT EXISTS idx_tenant_provisioning_history_tenant ON tenant_provisioning_history(tenant_id);
CREATE INDEX IF NOT EXISTS idx_tenant_provisioning_history_onboarding ON tenant_provisioning_history(onboarding_id);

-- Insert Sample Onboarding Templates
INSERT INTO onboarding_templates (template_key, template_name, description, category, configuration, security_policies, compliance_settings) VALUES 
(
    'healthcare-hipaa',
    'Healthcare HIPAA Compliant',
    'HIPAA-compliant configuration for healthcare organizations',
    'healthcare',
    '{
        "encryption_required": true,
        "audit_retention_years": 7,
        "data_residency": "US",
        "backup_frequency": "hourly"
    }'::JSONB,
    '[
        {
            "policy_name": "HIPAA Password Policy",
            "policy_type": "password",
            "rules": {
                "min_length": 14,
                "require_uppercase": true,
                "require_lowercase": true,
                "require_numbers": true,
                "require_symbols": true,
                "max_age_days": 60,
                "history_count": 24,
                "lockout_attempts": 3,
                "lockout_duration_minutes": 60
            }
        }
    ]'::JSONB,
    '{
        "hipaa_enabled": true,
        "audit_all_access": true,
        "data_encryption": "AES-256",
        "breach_notification": true,
        "risk_assessment_frequency": "quarterly"
    }'::JSONB
),
(
    'finance-sox',
    'Financial SOX Compliant',
    'SOX-compliant configuration for financial institutions',
    'finance',
    '{
        "encryption_required": true,
        "audit_retention_years": 7,
        "data_residency": "US",
        "segregation_of_duties": true
    }'::JSONB,
    '[
        {
            "policy_name": "SOX Password Policy",
            "policy_type": "password",
            "rules": {
                "min_length": 12,
                "require_uppercase": true,
                "require_lowercase": true,
                "require_numbers": true,
                "require_symbols": true,
                "max_age_days": 90,
                "history_count": 12,
                "lockout_attempts": 5,
                "lockout_duration_minutes": 30
            }
        }
    ]'::JSONB,
    '{
        "sox_enabled": true,
        "segregation_of_duties": true,
        "change_management": true,
        "audit_trail_immutable": true
    }'::JSONB
),
(
    'enterprise-standard',
    'Enterprise Standard',
    'Standard enterprise configuration with best practices',
    'enterprise',
    '{
        "encryption_required": true,
        "audit_retention_years": 3,
        "backup_frequency": "daily",
        "multi_region": false
    }'::JSONB,
    '[
        {
            "policy_name": "Enterprise Password Policy",
            "policy_type": "password",
            "rules": {
                "min_length": 12,
                "require_uppercase": true,
                "require_lowercase": true,
                "require_numbers": true,
                "require_symbols": true,
                "max_age_days": 90,
                "history_count": 12,
                "lockout_attempts": 5,
                "lockout_duration_minutes": 30
            }
        }
    ]'::JSONB,
    '{
        "audit_enabled": true,
        "security_monitoring": true,
        "compliance_reporting": true
    }'::JSONB
)
ON CONFLICT (template_key) DO NOTHING;

COMMENT ON TABLE enterprise_onboarding IS 'Tracks enterprise tenant onboarding processes';
COMMENT ON TABLE tenant_branding IS 'White-label branding configurations for tenants';
COMMENT ON TABLE onboarding_templates IS 'Pre-configured onboarding templates for different industries';
COMMENT ON TABLE bulk_import_jobs IS 'Tracks bulk import operations during onboarding';
COMMENT ON TABLE bulk_import_results IS 'Detailed results of bulk import operations';
COMMENT ON TABLE onboarding_notifications IS 'Notification system for onboarding processes';
COMMENT ON TABLE tenant_provisioning_history IS 'Audit trail for tenant provisioning activities';
