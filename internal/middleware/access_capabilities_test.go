package middleware

import "testing"

// Capabilities must say exactly what the access rules allow, role by role:
// the UI hides what is false, so a mismatch hides a usable screen or shows
// one that answers 403.
func TestAccountCapabilitiesPerRole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		account Account
		want    Capabilities
	}{
		{"viewer", Account{Active: true, Roles: []string{"viewer"}}, Capabilities{}},
		{"no role", Account{Active: true}, Capabilities{}},
		{"developer", Account{Active: true, Roles: []string{"developer"}}, Capabilities{Contribute: true}},
		{"auditor", Account{Active: true, Roles: []string{"auditor"}}, Capabilities{ViewAudit: true}},
		{"artifact admin", Account{Active: true, Roles: []string{"artifact_admin"}},
			Capabilities{Contribute: true, ManageRepositories: true}},
		{"security admin", Account{Active: true, Roles: []string{"security_admin"}},
			Capabilities{Contribute: true, ManageSecurity: true, ViewAudit: true}},
		{"developer and auditor", Account{Active: true, Roles: []string{"developer", "auditor"}},
			Capabilities{Contribute: true, ViewAudit: true}},
		{"admin", Account{Active: true, Roles: []string{"admin"}},
			Capabilities{Contribute: true, ManageRepositories: true, ManageSecurity: true, ViewAudit: true, TenantAdmin: true}},
		{"platform admin", Account{Active: true, SuperAdmin: true},
			Capabilities{Contribute: true, ManageRepositories: true, ManageSecurity: true, ViewAudit: true, TenantAdmin: true, PlatformAdmin: true}},
		{"inactive admin", Account{Active: false, Roles: []string{"admin"}}, Capabilities{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.account.Capabilities(); got != tc.want {
				t.Errorf("Capabilities() = %+v, want %+v", got, tc.want)
			}
		})
	}
}
