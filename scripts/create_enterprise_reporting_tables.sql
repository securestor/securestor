-- Enterprise Reporting System Database Schema

-- Report Templates
CREATE TABLE IF NOT EXISTS report_templates (
    template_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    template_name VARCHAR(255) NOT NULL,
    report_type VARCHAR(100) NOT NULL, -- security, compliance, performance, executive, operational
    category VARCHAR(100) NOT NULL, -- standard, custom, regulatory
    description TEXT,
    parameters JSONB DEFAULT '{}',
    data_sources JSONB DEFAULT '[]',
    output_formats JSONB DEFAULT '[]', -- pdf, excel, csv, json
    schedule JSONB,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_by UUID REFERENCES users_uuid(user_id),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_report_type CHECK (report_type IN ('security', 'compliance', 'performance', 'executive', 'operational')),
    CONSTRAINT valid_category CHECK (category IN ('standard', 'custom', 'regulatory'))
);

-- Generated Reports
CREATE TABLE IF NOT EXISTS generated_reports (
    report_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    template_id UUID REFERENCES report_templates(template_id),
    report_name VARCHAR(255) NOT NULL,
    report_type VARCHAR(100) NOT NULL,
    generated_by UUID REFERENCES users_uuid(user_id),
    generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    period_start TIMESTAMP WITH TIME ZONE,
    period_end TIMESTAMP WITH TIME ZONE,
    status VARCHAR(50) NOT NULL DEFAULT 'generating', -- generating, completed, failed, expired
    output_format VARCHAR(50) DEFAULT 'pdf',
    file_size BIGINT DEFAULT 0,
    file_path TEXT,
    download_url TEXT,
    expires_at TIMESTAMP WITH TIME ZONE,
    metadata JSONB DEFAULT '{}',
    error_message TEXT,
    
    CONSTRAINT valid_report_status CHECK (status IN ('generating', 'completed', 'failed', 'expired')),
    CONSTRAINT valid_output_format CHECK (output_format IN ('pdf', 'excel', 'csv', 'json'))
);

-- Custom Dashboards
CREATE TABLE IF NOT EXISTS custom_dashboards (
    dashboard_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    dashboard_name VARCHAR(255) NOT NULL,
    description TEXT,
    category VARCHAR(100) NOT NULL, -- executive, operational, security, compliance
    widgets JSONB DEFAULT '[]',
    layout JSONB DEFAULT '{}',
    permissions JSONB DEFAULT '{}',
    is_public BOOLEAN NOT NULL DEFAULT false,
    created_by UUID REFERENCES users_uuid(user_id),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_viewed TIMESTAMP WITH TIME ZONE,
    
    CONSTRAINT valid_dashboard_category CHECK (category IN ('executive', 'operational', 'security', 'compliance'))
);

-- Compliance Reports
CREATE TABLE IF NOT EXISTS compliance_reports (
    compliance_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    framework VARCHAR(100) NOT NULL, -- HIPAA, SOX, GDPR, PCI_DSS, SOC2
    report_type VARCHAR(100) NOT NULL, -- audit, assessment, gap_analysis
    compliance_score DECIMAL(5,2),
    controls_summary JSONB DEFAULT '{}',
    findings JSONB DEFAULT '[]',
    recommendations JSONB DEFAULT '[]',
    evidence_links JSONB DEFAULT '[]',
    assessor VARCHAR(255),
    assessment_period JSONB DEFAULT '{}',
    status VARCHAR(50) NOT NULL DEFAULT 'draft', -- draft, final, submitted, approved
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE,
    
    CONSTRAINT valid_compliance_framework CHECK (framework IN ('HIPAA', 'SOX', 'GDPR', 'PCI_DSS', 'SOC2', 'ISO27001', 'FedRAMP')),
    CONSTRAINT valid_compliance_report_type CHECK (report_type IN ('audit', 'assessment', 'gap_analysis')),
    CONSTRAINT valid_compliance_status CHECK (status IN ('draft', 'final', 'submitted', 'approved')),
    CONSTRAINT valid_compliance_score CHECK (compliance_score >= 0 AND compliance_score <= 100)
);

-- Executive Summaries
CREATE TABLE IF NOT EXISTS executive_summaries (
    summary_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    report_period JSONB NOT NULL DEFAULT '{}',
    executive_kpis JSONB DEFAULT '{}',
    security_overview JSONB DEFAULT '{}',
    compliance_overview JSONB DEFAULT '{}',
    operational_metrics JSONB DEFAULT '{}',
    risk_assessment JSONB DEFAULT '{}',
    key_insights JSONB DEFAULT '[]',
    action_items JSONB DEFAULT '[]',
    trend_analysis JSONB DEFAULT '{}',
    generated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    presented_by VARCHAR(255)
);

-- Report Metrics (for aggregated reporting data)
CREATE TABLE IF NOT EXISTS report_metrics (
    metric_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    metric_name VARCHAR(255) NOT NULL,
    metric_type VARCHAR(100) NOT NULL, -- kpi, trend, benchmark
    value DECIMAL(15,4) NOT NULL,
    previous_value DECIMAL(15,4),
    change_percent DECIMAL(10,4),
    trend VARCHAR(20), -- up, down, stable
    period VARCHAR(50) NOT NULL, -- daily, weekly, monthly, quarterly, yearly
    dimensions JSONB DEFAULT '{}',
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_metric_type CHECK (metric_type IN ('kpi', 'trend', 'benchmark')),
    CONSTRAINT valid_trend CHECK (trend IN ('up', 'down', 'stable'))
);

-- Report Schedules (for tracking scheduled report executions)
CREATE TABLE IF NOT EXISTS report_schedules (
    schedule_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    template_id UUID NOT NULL REFERENCES report_templates(template_id) ON DELETE CASCADE,
    schedule_type VARCHAR(50) NOT NULL, -- once, daily, weekly, monthly, quarterly, yearly
    frequency INTEGER NOT NULL DEFAULT 1,
    days_of_week JSONB DEFAULT '[]',
    day_of_month INTEGER,
    time_of_day TIME,
    recipients JSONB DEFAULT '[]',
    is_active BOOLEAN NOT NULL DEFAULT true,
    next_run TIMESTAMP WITH TIME ZONE,
    last_run TIMESTAMP WITH TIME ZONE,
    timezone VARCHAR(50) DEFAULT 'UTC',
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_schedule_type CHECK (schedule_type IN ('once', 'daily', 'weekly', 'monthly', 'quarterly', 'yearly')),
    CONSTRAINT valid_frequency CHECK (frequency > 0),
    CONSTRAINT valid_day_of_month CHECK (day_of_month IS NULL OR (day_of_month >= 1 AND day_of_month <= 31))
);

-- Report Access Log (for audit and analytics)
CREATE TABLE IF NOT EXISTS report_access_log (
    access_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    report_id UUID REFERENCES generated_reports(report_id),
    dashboard_id UUID REFERENCES custom_dashboards(dashboard_id),
    user_id UUID REFERENCES users_uuid(user_id),
    access_type VARCHAR(50) NOT NULL, -- view, download, share, export
    ip_address INET,
    user_agent TEXT,
    access_duration INTEGER, -- seconds
    accessed_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    
    CONSTRAINT valid_access_type CHECK (access_type IN ('view', 'download', 'share', 'export'))
);

-- Report Sharing (for sharing reports with external users)
CREATE TABLE IF NOT EXISTS report_sharing (
    share_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants_uuid(tenant_id) ON DELETE CASCADE,
    report_id UUID REFERENCES generated_reports(report_id),
    dashboard_id UUID REFERENCES custom_dashboards(dashboard_id),
    shared_by UUID REFERENCES users_uuid(user_id),
    shared_with_email VARCHAR(255),
    share_token VARCHAR(255) UNIQUE,
    permissions JSONB DEFAULT '{}', -- view, download, comment
    expires_at TIMESTAMP WITH TIME ZONE,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_accessed TIMESTAMP WITH TIME ZONE,
    access_count INTEGER DEFAULT 0
);

-- Create indexes for performance
CREATE INDEX IF NOT EXISTS idx_report_templates_tenant_type ON report_templates(tenant_id, report_type);
CREATE INDEX IF NOT EXISTS idx_report_templates_active ON report_templates(is_active);

CREATE INDEX IF NOT EXISTS idx_generated_reports_tenant_type ON generated_reports(tenant_id, report_type);
CREATE INDEX IF NOT EXISTS idx_generated_reports_status ON generated_reports(status);
CREATE INDEX IF NOT EXISTS idx_generated_reports_generated_at ON generated_reports(generated_at);
CREATE INDEX IF NOT EXISTS idx_generated_reports_template ON generated_reports(template_id);

CREATE INDEX IF NOT EXISTS idx_custom_dashboards_tenant_category ON custom_dashboards(tenant_id, category);
CREATE INDEX IF NOT EXISTS idx_custom_dashboards_public ON custom_dashboards(is_public);
CREATE INDEX IF NOT EXISTS idx_custom_dashboards_created_by ON custom_dashboards(created_by);

CREATE INDEX IF NOT EXISTS idx_compliance_reports_tenant_framework ON compliance_reports(tenant_id, framework);
CREATE INDEX IF NOT EXISTS idx_compliance_reports_status ON compliance_reports(status);
CREATE INDEX IF NOT EXISTS idx_compliance_reports_created_at ON compliance_reports(created_at);

CREATE INDEX IF NOT EXISTS idx_executive_summaries_tenant ON executive_summaries(tenant_id);
CREATE INDEX IF NOT EXISTS idx_executive_summaries_generated_at ON executive_summaries(generated_at);

CREATE INDEX IF NOT EXISTS idx_report_metrics_tenant_name ON report_metrics(tenant_id, metric_name);
CREATE INDEX IF NOT EXISTS idx_report_metrics_timestamp ON report_metrics(timestamp);
CREATE INDEX IF NOT EXISTS idx_report_metrics_period ON report_metrics(period);

CREATE INDEX IF NOT EXISTS idx_report_schedules_tenant ON report_schedules(tenant_id);
CREATE INDEX IF NOT EXISTS idx_report_schedules_next_run ON report_schedules(next_run);
CREATE INDEX IF NOT EXISTS idx_report_schedules_active ON report_schedules(is_active);

CREATE INDEX IF NOT EXISTS idx_report_access_log_tenant ON report_access_log(tenant_id);
CREATE INDEX IF NOT EXISTS idx_report_access_log_user ON report_access_log(user_id);
CREATE INDEX IF NOT EXISTS idx_report_access_log_accessed_at ON report_access_log(accessed_at);

CREATE INDEX IF NOT EXISTS idx_report_sharing_token ON report_sharing(share_token);
CREATE INDEX IF NOT EXISTS idx_report_sharing_expires_at ON report_sharing(expires_at);

-- Insert sample report templates
DO $$
DECLARE
    sample_tenant_id UUID;
    sample_user_id UUID;
BEGIN
    -- Get sample tenant and user IDs
    SELECT tenant_id INTO sample_tenant_id FROM tenants_uuid LIMIT 1;
    SELECT user_id INTO sample_user_id FROM users_uuid LIMIT 1;
    
    -- Only insert sample data if we have valid IDs
    IF sample_tenant_id IS NOT NULL AND sample_user_id IS NOT NULL THEN
        -- Standard Security Report Template
        INSERT INTO report_templates (tenant_id, template_name, report_type, category, description, parameters, data_sources, output_formats, is_active, created_by) VALUES
        (
            sample_tenant_id,
            'Monthly Security Report',
            'security',
            'standard',
            'Comprehensive monthly security analysis including threats, incidents, and vulnerabilities',
            '{"period": "monthly", "include_trends": true, "detailed_analysis": true}',
            '["security_alerts", "incident_responses", "vulnerability_scans", "threat_intelligence"]',
            '["pdf", "excel"]',
            true,
            sample_user_id
        ),
        (
            sample_tenant_id,
            'HIPAA Compliance Assessment',
            'compliance',
            'regulatory',
            'Quarterly HIPAA compliance assessment and gap analysis',
            '{"framework": "HIPAA", "assessment_type": "comprehensive", "include_remediation": true}',
            '["compliance_audits", "access_controls", "audit_logs", "encryption_status"]',
            '["pdf", "excel", "csv"]',
            true,
            sample_user_id
        ),
        (
            sample_tenant_id,
            'Executive Dashboard Summary',
            'executive',
            'standard',
            'High-level executive summary with KPIs and strategic insights',
            '{"period": "quarterly", "include_forecasts": true, "executive_level": true}',
            '["performance_metrics", "security_overview", "compliance_status", "operational_metrics"]',
            '["pdf", "json"]',
            true,
            sample_user_id
        ),
        (
            sample_tenant_id,
            'System Performance Report',
            'performance',
            'standard',
            'Detailed system performance analysis with SLA tracking',
            '{"period": "weekly", "include_sla": true, "detailed_metrics": true}',
            '["performance_metrics", "sla_metrics", "system_logs", "usage_statistics"]',
            '["pdf", "excel", "csv"]',
            true,
            sample_user_id
        ),
        (
            sample_tenant_id,
            'Operational Efficiency Report',
            'operational',
            'custom',
            'Custom operational efficiency analysis with cost optimization insights',
            '{"period": "monthly", "include_costs": true, "optimization_focus": true}',
            '["operational_metrics", "cost_data", "resource_utilization", "user_analytics"]',
            '["excel", "csv"]',
            true,
            sample_user_id
        );

        -- Sample Custom Dashboard
        INSERT INTO custom_dashboards (tenant_id, dashboard_name, description, category, widgets, layout, permissions, is_public, created_by) VALUES
        (
            sample_tenant_id,
            'Security Operations Center',
            'Real-time security monitoring dashboard for SOC team',
            'security',
            '[
                {
                    "widget_id": "security_alerts",
                    "widget_type": "chart",
                    "title": "Security Alerts Trend",
                    "data_source": "security_alerts",
                    "configuration": {"chart_type": "line", "time_range": "24h"},
                    "position": {"x": 0, "y": 0, "width": 6, "height": 4},
                    "refresh_rate": 300,
                    "is_visible": true
                },
                {
                    "widget_id": "threat_level",
                    "widget_type": "metric",
                    "title": "Current Threat Level",
                    "data_source": "threat_intelligence",
                    "configuration": {"metric_type": "gauge", "thresholds": [25, 50, 75]},
                    "position": {"x": 6, "y": 0, "width": 3, "height": 2},
                    "refresh_rate": 60,
                    "is_visible": true
                },
                {
                    "widget_id": "incident_status",
                    "widget_type": "table",
                    "title": "Active Incidents",
                    "data_source": "incident_responses",
                    "configuration": {"columns": ["incident_id", "severity", "status", "assigned_team"], "max_rows": 10},
                    "position": {"x": 0, "y": 4, "width": 9, "height": 4},
                    "refresh_rate": 120,
                    "is_visible": true
                }
            ]',
            '{"grid_size": 12, "row_height": 60, "margin": [10, 10]}',
            '{"view": ["security_team", "admin"], "edit": ["admin"]}',
            false,
            sample_user_id
        ),
        (
            sample_tenant_id,
            'Executive Overview',
            'Executive-level dashboard with key business metrics',
            'executive',
            '[
                {
                    "widget_id": "kpi_overview",
                    "widget_type": "metric",
                    "title": "Key Performance Indicators",
                    "data_source": "executive_kpis",
                    "configuration": {"layout": "grid", "metrics": ["security_score", "compliance_score", "uptime", "satisfaction"]},
                    "position": {"x": 0, "y": 0, "width": 12, "height": 3},
                    "refresh_rate": 3600,
                    "is_visible": true
                },
                {
                    "widget_id": "trend_analysis",
                    "widget_type": "chart",
                    "title": "Performance Trends",
                    "data_source": "trend_metrics",
                    "configuration": {"chart_type": "multi_line", "time_range": "3m", "metrics": ["security", "compliance", "performance"]},
                    "position": {"x": 0, "y": 3, "width": 8, "height": 5},
                    "refresh_rate": 1800,
                    "is_visible": true
                },
                {
                    "widget_id": "risk_assessment",
                    "widget_type": "chart",
                    "title": "Risk Assessment",
                    "data_source": "risk_metrics",
                    "configuration": {"chart_type": "donut", "categories": ["security", "operational", "compliance", "financial"]},
                    "position": {"x": 8, "y": 3, "width": 4, "height": 5},
                    "refresh_rate": 3600,
                    "is_visible": true
                }
            ]',
            '{"grid_size": 12, "row_height": 80, "margin": [15, 15]}',
            '{"view": ["executive", "admin"], "edit": ["admin"]}',
            false,
            sample_user_id
        );

        -- Sample Report Metrics
        INSERT INTO report_metrics (tenant_id, metric_name, metric_type, value, previous_value, change_percent, trend, period) VALUES
        (sample_tenant_id, 'security_score', 'kpi', 85.5, 82.1, 4.1, 'up', 'monthly'),
        (sample_tenant_id, 'compliance_score', 'kpi', 88.7, 87.2, 1.7, 'up', 'monthly'),
        (sample_tenant_id, 'uptime_percentage', 'kpi', 99.95, 99.89, 0.06, 'up', 'monthly'),
        (sample_tenant_id, 'user_satisfaction', 'kpi', 4.3, 4.1, 4.9, 'up', 'monthly'),
        (sample_tenant_id, 'cost_efficiency', 'kpi', 15.3, 12.8, 19.5, 'up', 'monthly'),
        (sample_tenant_id, 'incident_resolution_time', 'kpi', 45.2, 58.7, -23.0, 'up', 'monthly'),
        (sample_tenant_id, 'vulnerability_patch_rate', 'kpi', 92.3, 88.9, 3.8, 'up', 'monthly');

        RAISE NOTICE 'Sample reporting data inserted successfully with tenant_id: % and user_id: %', sample_tenant_id, sample_user_id;
    ELSE
        RAISE NOTICE 'No existing tenants or users found - skipping sample data insertion';
    END IF;
END $$;

-- Add comments for documentation
COMMENT ON TABLE report_templates IS 'Templates for generating various types of enterprise reports';
COMMENT ON TABLE generated_reports IS 'Generated report instances with metadata and file information';
COMMENT ON TABLE custom_dashboards IS 'Custom dashboard configurations for different user roles';
COMMENT ON TABLE compliance_reports IS 'Compliance assessment reports for various frameworks';
COMMENT ON TABLE executive_summaries IS 'Executive-level summary reports with KPIs and insights';
COMMENT ON TABLE report_metrics IS 'Aggregated metrics for reporting and analytics';
COMMENT ON TABLE report_schedules IS 'Scheduled report execution configuration';
COMMENT ON TABLE report_access_log IS 'Audit log for report and dashboard access';
COMMENT ON TABLE report_sharing IS 'External sharing configuration for reports and dashboards';