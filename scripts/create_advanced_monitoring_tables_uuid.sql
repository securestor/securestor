-- Advanced Monitoring System Database Schema (Updated for existing UUID schema)

-- Threat Detection Rules
CREATE TABLE IF NOT EXISTS threat_detection_rules (
    rule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    rule_name VARCHAR(255) NOT NULL,
    rule_type VARCHAR(100) NOT NULL, -- login_anomaly, data_access, privilege_escalation, brute_force
    severity VARCHAR(50) NOT NULL, -- low, medium, high, critical
    conditions JSONB NOT NULL DEFAULT '{}',
    actions JSONB NOT NULL DEFAULT '[]',
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_triggered TIMESTAMP WITH TIME ZONE,
    trigger_count INTEGER NOT NULL DEFAULT 0,
    created_by UUID REFERENCES users_uuid(user_id),
    
    CONSTRAINT valid_rule_type CHECK (rule_type IN ('login_anomaly', 'data_access', 'privilege_escalation', 'brute_force')),
    CONSTRAINT valid_severity CHECK (severity IN ('low', 'medium', 'high', 'critical'))
);

-- Security Alerts
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID REFERENCES users_uuid(user_id),
    rule_id UUID REFERENCES threat_detection_rules(rule_id),
    alert_type VARCHAR(100) NOT NULL,
    severity VARCHAR(50) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    event_data JSONB DEFAULT '{}',
    status VARCHAR(50) NOT NULL DEFAULT 'open', -- open, investigating, resolved, false_positive
    risk_score DECIMAL(5,2) DEFAULT 0.0,
    assigned_to UUID REFERENCES users_uuid(user_id),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE,
    ip_address INET,
    user_agent TEXT,
    geo_location JSONB DEFAULT '{}',
    resolution_notes TEXT,
    
    CONSTRAINT valid_alert_status CHECK (status IN ('open', 'investigating', 'resolved', 'false_positive')),
    CONSTRAINT valid_alert_severity CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT valid_risk_score CHECK (risk_score >= 0 AND risk_score <= 100)
);

-- User Behavior Profiles
CREATE TABLE IF NOT EXISTS user_behavior_profiles (
    profile_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users_uuid(user_id) ON DELETE CASCADE,
    login_patterns JSONB DEFAULT '{}',
    access_patterns JSONB DEFAULT '{}',
    location_profile JSONB DEFAULT '{}',
    device_profile JSONB DEFAULT '{}',
    risk_factors JSONB DEFAULT '{}',
    baseline_score DECIMAL(5,2) DEFAULT 50.0,
    last_updated TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    UNIQUE(tenant_id, user_id),
    CONSTRAINT valid_baseline_score CHECK (baseline_score >= 0 AND baseline_score <= 100)
);

-- Anomaly Detections
CREATE TABLE IF NOT EXISTS anomaly_detections (
    anomaly_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users_uuid(user_id) ON DELETE CASCADE,
    anomaly_type VARCHAR(100) NOT NULL, -- login_time, location, access_pattern, volume
    severity VARCHAR(50) NOT NULL,
    anomaly_score DECIMAL(5,2) NOT NULL,
    baseline DECIMAL(10,2),
    current_value DECIMAL(10,2),
    deviation DECIMAL(10,2),
    description TEXT,
    event_data JSONB DEFAULT '{}',
    status VARCHAR(50) NOT NULL DEFAULT 'new', -- new, reviewed, confirmed, false_positive
    detected_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_at TIMESTAMP WITH TIME ZONE,
    reviewed_by UUID REFERENCES users_uuid(user_id),
    
    CONSTRAINT valid_anomaly_type CHECK (anomaly_type IN ('login_time', 'location', 'access_pattern', 'volume')),
    CONSTRAINT valid_anomaly_severity CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT valid_anomaly_status CHECK (status IN ('new', 'reviewed', 'confirmed', 'false_positive')),
    CONSTRAINT valid_anomaly_score CHECK (anomaly_score >= 0 AND anomaly_score <= 1)
);

-- Performance Metrics
CREATE TABLE IF NOT EXISTS performance_metrics (
    metric_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    metric_name VARCHAR(255) NOT NULL,
    metric_type VARCHAR(100) NOT NULL, -- response_time, throughput, error_rate, resource_usage
    value DECIMAL(15,4) NOT NULL,
    unit VARCHAR(50),
    threshold DECIMAL(15,4),
    status VARCHAR(50) NOT NULL DEFAULT 'normal', -- normal, warning, critical
    tags JSONB DEFAULT '{}',
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_metric_type CHECK (metric_type IN ('response_time', 'throughput', 'error_rate', 'resource_usage')),
    CONSTRAINT valid_metric_status CHECK (status IN ('normal', 'warning', 'critical'))
);

-- SLA Metrics
CREATE TABLE IF NOT EXISTS sla_metrics (
    sla_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    sla_name VARCHAR(255) NOT NULL,
    metric_type VARCHAR(100) NOT NULL, -- uptime, response_time, error_rate
    target DECIMAL(10,4) NOT NULL,
    current DECIMAL(10,4) NOT NULL,
    period VARCHAR(50) NOT NULL, -- daily, weekly, monthly
    status VARCHAR(50) NOT NULL DEFAULT 'met', -- met, at_risk, breached
    last_calculated TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    next_calculation TIMESTAMP WITH TIME ZONE NOT NULL,
    
    CONSTRAINT valid_sla_metric_type CHECK (metric_type IN ('uptime', 'response_time', 'error_rate')),
    CONSTRAINT valid_sla_period CHECK (period IN ('daily', 'weekly', 'monthly')),
    CONSTRAINT valid_sla_status CHECK (status IN ('met', 'at_risk', 'breached'))
);

-- Incident Responses
CREATE TABLE IF NOT EXISTS incident_responses (
    incident_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    alert_id UUID REFERENCES security_alerts(alert_id),
    incident_type VARCHAR(100) NOT NULL,
    severity VARCHAR(50) NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'created', -- created, in_progress, resolved, escalated
    title VARCHAR(500) NOT NULL,
    description TEXT,
    actions JSONB DEFAULT '[]',
    assigned_team VARCHAR(255),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP WITH TIME ZONE,
    resolution TEXT,
    escalated_to UUID REFERENCES users_uuid(user_id),
    
    CONSTRAINT valid_incident_severity CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT valid_incident_status CHECK (status IN ('created', 'in_progress', 'resolved', 'escalated'))
);

-- Monitoring Configuration
CREATE TABLE IF NOT EXISTS monitoring_configuration (
    config_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    config_name VARCHAR(255) NOT NULL,
    config_type VARCHAR(100) NOT NULL, -- alert_threshold, monitoring_interval, retention_policy
    config_value JSONB NOT NULL DEFAULT '{}',
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by UUID REFERENCES users_uuid(user_id),
    
    UNIQUE(tenant_id, config_name)
);

-- Notification Settings
CREATE TABLE IF NOT EXISTS notification_settings (
    setting_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    user_id UUID REFERENCES users_uuid(user_id),
    notification_type VARCHAR(100) NOT NULL, -- email, sms, webhook, slack
    event_types JSONB NOT NULL DEFAULT '[]', -- which events trigger notifications
    severity_levels JSONB NOT NULL DEFAULT '[]', -- which severity levels trigger notifications
    contact_info JSONB NOT NULL DEFAULT '{}', -- email, phone, webhook URL, etc.
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_notification_type CHECK (notification_type IN ('email', 'sms', 'webhook', 'slack'))
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_threat_detection_rules_tenant_active ON threat_detection_rules(tenant_id, is_active);
CREATE INDEX IF NOT EXISTS idx_threat_detection_rules_type ON threat_detection_rules(rule_type);

CREATE INDEX IF NOT EXISTS idx_security_alerts_tenant_status ON security_alerts(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_security_alerts_severity ON security_alerts(severity);
CREATE INDEX IF NOT EXISTS idx_security_alerts_created_at ON security_alerts(created_at);
CREATE INDEX IF NOT EXISTS idx_security_alerts_user_id ON security_alerts(user_id);
CREATE INDEX IF NOT EXISTS idx_security_alerts_ip_address ON security_alerts(ip_address);

CREATE INDEX IF NOT EXISTS idx_user_behavior_profiles_tenant_user ON user_behavior_profiles(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_user_behavior_profiles_last_updated ON user_behavior_profiles(last_updated);

CREATE INDEX IF NOT EXISTS idx_anomaly_detections_tenant_user ON anomaly_detections(tenant_id, user_id);
CREATE INDEX IF NOT EXISTS idx_anomaly_detections_type ON anomaly_detections(anomaly_type);
CREATE INDEX IF NOT EXISTS idx_anomaly_detections_status ON anomaly_detections(status);
CREATE INDEX IF NOT EXISTS idx_anomaly_detections_detected_at ON anomaly_detections(detected_at);

CREATE INDEX IF NOT EXISTS idx_performance_metrics_tenant_type ON performance_metrics(tenant_id, metric_type);
CREATE INDEX IF NOT EXISTS idx_performance_metrics_timestamp ON performance_metrics(timestamp);
CREATE INDEX IF NOT EXISTS idx_performance_metrics_status ON performance_metrics(status);

CREATE INDEX IF NOT EXISTS idx_sla_metrics_tenant_type ON sla_metrics(tenant_id, metric_type);
CREATE INDEX IF NOT EXISTS idx_sla_metrics_status ON sla_metrics(status);
CREATE INDEX IF NOT EXISTS idx_sla_metrics_next_calculation ON sla_metrics(next_calculation);

CREATE INDEX IF NOT EXISTS idx_incident_responses_tenant_status ON incident_responses(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_incident_responses_severity ON incident_responses(severity);
CREATE INDEX IF NOT EXISTS idx_incident_responses_created_at ON incident_responses(created_at);

CREATE INDEX IF NOT EXISTS idx_monitoring_configuration_tenant_type ON monitoring_configuration(tenant_id, config_type);
CREATE INDEX IF NOT EXISTS idx_notification_settings_tenant_user ON notification_settings(tenant_id, user_id);

-- Get a sample tenant and user ID for test data
-- We'll use the first tenant and user from existing tables
DO $$
DECLARE
    sample_tenant_id UUID;
    sample_user_id UUID;
    admin_user_id UUID;
BEGIN
    -- Get sample tenant ID
    SELECT tenant_id INTO sample_tenant_id FROM tenants_uuid LIMIT 1;
    
    -- Get sample user IDs
    SELECT user_id INTO sample_user_id FROM users_uuid LIMIT 1;
    SELECT user_id INTO admin_user_id FROM users_uuid OFFSET 1 LIMIT 1;
    
    -- Only insert sample data if we have valid IDs
    IF sample_tenant_id IS NOT NULL AND sample_user_id IS NOT NULL THEN
        -- Insert sample threat detection rules
        INSERT INTO threat_detection_rules (tenant_id, rule_name, rule_type, severity, conditions, actions, is_active) VALUES
        (
            sample_tenant_id,
            'Brute Force Login Detection',
            'brute_force',
            'high',
            '{"max_attempts": 5, "time_window_minutes": 15, "block_duration_minutes": 60}',
            '["alert", "block", "notify"]',
            true
        ),
        (
            sample_tenant_id,
            'Off-Hours Login Detection',
            'login_anomaly',
            'medium',
            '{"business_hours_start": 6, "business_hours_end": 22, "timezone": "UTC"}',
            '["alert", "notify"]',
            true
        ),
        (
            sample_tenant_id,
            'Excessive Data Access',
            'data_access',
            'high',
            '{"max_requests_per_hour": 100, "sensitive_resources": ["financials", "pii"]}',
            '["alert", "quarantine", "notify"]',
            true
        ),
        (
            sample_tenant_id,
            'Privilege Escalation Detection',
            'privilege_escalation',
            'critical',
            '{"monitor_role_changes": true, "admin_role_assignment": true}',
            '["alert", "block", "notify", "escalate"]',
            true
        );

        -- Insert sample user behavior profiles
        INSERT INTO user_behavior_profiles (tenant_id, user_id, login_patterns, access_patterns, location_profile, device_profile, risk_factors, baseline_score) VALUES
        (
            sample_tenant_id,
            sample_user_id,
            '{"typical_hours": [8, 9, 10, 11, 12, 13, 14, 15, 16, 17], "typical_days": [1, 2, 3, 4, 5]}',
            '{"daily_activity_count": 50, "common_resources": ["dashboard", "reports", "settings"]}',
            '{"typical_countries": ["US"], "typical_cities": ["New York", "San Francisco"]}',
            '{"typical_browsers": ["Chrome", "Firefox"], "typical_os": ["Windows", "macOS"]}',
            '{"geographic_risk": 0.1, "device_risk": 0.1, "time_risk": 0.1}',
            25.0
        );

        -- Insert admin user profile if we have one
        IF admin_user_id IS NOT NULL THEN
            INSERT INTO user_behavior_profiles (tenant_id, user_id, login_patterns, access_patterns, location_profile, device_profile, risk_factors, baseline_score) VALUES
            (
                sample_tenant_id,
                admin_user_id,
                '{"typical_hours": [7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18], "typical_days": [1, 2, 3, 4, 5]}',
                '{"daily_activity_count": 75, "common_resources": ["admin", "users", "security", "reports"]}',
                '{"typical_countries": ["US"], "typical_cities": ["Seattle", "Portland"]}',
                '{"typical_browsers": ["Chrome"], "typical_os": ["macOS"]}',
                '{"geographic_risk": 0.05, "device_risk": 0.05, "time_risk": 0.05}',
                15.0
            );
        END IF;

        -- Insert sample monitoring configuration
        INSERT INTO monitoring_configuration (tenant_id, config_name, config_type, config_value, is_active) VALUES
        (
            sample_tenant_id,
            'Response Time Threshold',
            'alert_threshold',
            '{"warning": 500, "critical": 1000, "unit": "milliseconds"}',
            true
        ),
        (
            sample_tenant_id,
            'Error Rate Threshold',
            'alert_threshold',
            '{"warning": 5, "critical": 10, "unit": "percentage"}',
            true
        ),
        (
            sample_tenant_id,
            'Monitoring Interval',
            'monitoring_interval',
            '{"performance_metrics": 300, "security_scan": 600, "anomaly_detection": 900, "unit": "seconds"}',
            true
        ),
        (
            sample_tenant_id,
            'Data Retention Policy',
            'retention_policy',
            '{"alerts": 365, "metrics": 90, "logs": 30, "anomalies": 180, "unit": "days"}',
            true
        );

        -- Insert sample notification settings
        INSERT INTO notification_settings (tenant_id, user_id, notification_type, event_types, severity_levels, contact_info, is_active) VALUES
        (
            sample_tenant_id,
            sample_user_id,
            'email',
            '["security_alert", "anomaly_detected", "sla_breach"]',
            '["medium", "high", "critical"]',
            '{"email": "admin@healthcare-org.com"}',
            true
        ),
        (
            sample_tenant_id,
            NULL,
            'webhook',
            '["all"]',
            '["critical"]',
            '{"webhook_url": "https://api.healthcare-org.com/webhooks/security", "secret": "webhook_secret_123"}',
            true
        );

        RAISE NOTICE 'Sample monitoring data inserted successfully with tenant_id: % and user_id: %', sample_tenant_id, sample_user_id;
    ELSE
        RAISE NOTICE 'No existing tenants or users found - skipping sample data insertion';
    END IF;
END $$;

-- Add comments for documentation
COMMENT ON TABLE threat_detection_rules IS 'Rules for detecting security threats and anomalies';
COMMENT ON TABLE security_alerts IS 'Security alerts generated by threat detection rules';
COMMENT ON TABLE user_behavior_profiles IS 'Baseline behavior profiles for anomaly detection';
COMMENT ON TABLE anomaly_detections IS 'Detected anomalies in user behavior';
COMMENT ON TABLE performance_metrics IS 'System performance metrics and measurements';
COMMENT ON TABLE sla_metrics IS 'Service Level Agreement tracking and metrics';
COMMENT ON TABLE incident_responses IS 'Automated and manual incident response records';
COMMENT ON TABLE monitoring_configuration IS 'Monitoring system configuration settings';
COMMENT ON TABLE notification_settings IS 'User notification preferences and settings';