package middleware

import "testing"

// Legal holds name cases under investigation: only auditors and security
// admins read them, and security admins or admins change them. Anyone may
// ask whether one artifact is held, which explains a refused delete.
func TestLegalHoldAccessLevels(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         accessLevel
	}{
		{"GET", apiPrefix + "/compliance/legal-holds", levelAudit},
		{"GET", apiPrefix + "/compliance/legal-holds/:id", levelAudit},
		{"GET", apiPrefix + "/compliance/legal-holds/check-artifact/:id", levelRead},
		{"POST", apiPrefix + "/compliance/legal-holds", levelSecurity},
		{"POST", apiPrefix + "/compliance/legal-holds/:id/release", levelSecurity},
		{"POST", apiPrefix + "/compliance/legal-holds/:id/release/confirm", levelSecurity},
		{"PUT", apiPrefix + "/compliance/legal-holds/:id", levelSecurity},
	} {
		if got := requiredLevel(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: level %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

// Retention, erasure and the compliance trail: people's data is for
// auditors; destructive changes for security admins; previews for anyone.
func TestComplianceAccessLevels(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         accessLevel
	}{
		{"GET", apiPrefix + "/compliance/audit-logs", levelAudit},
		{"GET", apiPrefix + "/compliance/audit-logs/export", levelAudit},
		{"GET", apiPrefix + "/compliance/erasure-requests", levelAudit},
		{"GET", apiPrefix + "/compliance/erasure-requests/:id", levelAudit},
		{"GET", apiPrefix + "/compliance/erasure-certificates/:id/download", levelAudit},
		{"GET", apiPrefix + "/compliance/retention/runs/:id", levelAudit},
		{"GET", apiPrefix + "/compliance/retention/rules", levelRead},
		{"POST", apiPrefix + "/compliance/erase-request", levelSecurity},
		{"POST", apiPrefix + "/compliance/erasure-requests/:id/approve", levelSecurity},
		{"POST", apiPrefix + "/compliance/erasure-requests/:id/execute", levelSecurity},
		{"POST", apiPrefix + "/compliance/retention/rules", levelSecurity},
		{"PUT", apiPrefix + "/compliance/retention/rules/:id", levelSecurity},
		{"POST", apiPrefix + "/compliance/retention/rules/:id/run", levelSecurity},
		{"POST", apiPrefix + "/compliance/retention/rules/preview", levelRead},
		{"POST", apiPrefix + "/compliance/retention/rules/:id/preview", levelRead},
	} {
		if got := requiredLevel(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: level %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}

// The Scanners page: anyone may list the scanners; the scan settings and
// starting the scanners' programs are for security admins.
func TestScannerAccessLevels(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		want         accessLevel
	}{
		{"GET", apiPrefix + "/security-tools", levelRead},
		{"GET", apiPrefix + "/security-tools/:id", levelRead},
		{"GET", apiPrefix + "/security-tools/settings", levelSecurity},
		{"POST", apiPrefix + "/security-tools/:id/health-check", levelSecurity},
	} {
		if got := requiredLevel(tc.method, tc.path); got != tc.want {
			t.Errorf("%s %s: level %v, want %v", tc.method, tc.path, got, tc.want)
		}
	}
}
