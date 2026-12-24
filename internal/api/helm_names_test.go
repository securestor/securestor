package api

import "testing"

// Chart name and version come from Chart.yaml inside the uploaded archive and
// become the stored file name, so nothing that can form a path may pass.
func TestValidHelmPart(t *testing.T) {
	for _, ok := range []string{"nginx", "my-chart", "1.0.0", "1.2.3-rc.1+build.5", "chart_v2"} {
		if !validHelmPart(ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
	for _, bad := range []string{"", "../x", "a/b", `a\\b`, "..", "x..y", ".hidden", "-x", "a b", "name\x00"} {
		if validHelmPart(bad) {
			t.Errorf("%q must be rejected", bad)
		}
	}
}
