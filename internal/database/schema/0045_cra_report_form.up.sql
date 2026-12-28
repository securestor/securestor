-- The text of a CRA report as the EU's reporting platform asks for it, so that
-- nobody has to collect it while the 24 hours are running.
ALTER TABLE products ADD COLUMN member_states TEXT[] NOT NULL DEFAULT '{}';

ALTER TABLE cra_reports ADD COLUMN form JSONB NOT NULL DEFAULT '{}';

-- What was in the form when the step was recorded.
ALTER TABLE cra_report_submissions ADD COLUMN content JSONB;

-- The product releases a report is about.
CREATE TABLE cra_report_releases (
	report_id UUID NOT NULL REFERENCES cra_reports(report_id) ON DELETE CASCADE,
	release_id UUID NOT NULL REFERENCES product_releases(release_id) ON DELETE CASCADE,
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	PRIMARY KEY (report_id, release_id)
);
CREATE INDEX idx_cra_report_releases_release ON cra_report_releases(release_id);
