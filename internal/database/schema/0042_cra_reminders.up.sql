-- Reminders already sent about a CRA report, or about an exploited vulnerability
-- that nobody has decided on. due_at is part of the key: a deadline that moves
-- gets its reminders again.
CREATE TABLE cra_reminders (
	reminder_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id UUID NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
	report_id UUID REFERENCES cra_reports(report_id) ON DELETE CASCADE,
	exposure_id UUID REFERENCES exploited_exposures(exposure_id) ON DELETE CASCADE,
	stage VARCHAR(20) NOT NULL,
	step VARCHAR(20) NOT NULL,
	due_at TIMESTAMPTZ NOT NULL,
	sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (num_nonnulls(report_id, exposure_id) = 1),
	UNIQUE (report_id, stage, step, due_at),
	UNIQUE (exposure_id, stage, step, due_at)
);
