package vulndb

import "testing"

func TestKnown(t *testing.T) {
	from := func(events ...event) []affected {
		return []affected{{Ranges: []versionRange{{Type: "SEMVER", Events: events}}}}
	}
	hijacked := Known{"npm", []knownAdvisory{
		{"GHSA-1", from(event{Introduced: "0"}, event{Fixed: "1.2.4"})},
		{"MAL-1", []affected{{Versions: []string{"1.3.0"}}}},
	}}
	for version, want := range map[string]string{"1.2.3": "", "1.2.4": "", "1.3.0": "MAL-1", "1.3.1": "", "strange": ""} {
		if got := hijacked.Malicious(version); got != want {
			t.Errorf("%s: %q, want %q", version, got, want)
		}
	}
	for version, want := range map[string]bool{"1.2.3": false, "1.2.4": true, "1.3.0": false, "": false} {
		if got := hijacked.Fixes(version); got != want {
			t.Errorf("fixes %q: %v", version, got)
		}
	}
	whole := Known{"npm", []knownAdvisory{{"MAL-2", from(event{Introduced: "0"})}}}
	for _, version := range []string{"0.0.1", "99.9.9", "strange"} {
		if whole.Malicious(version) != "MAL-2" {
			t.Errorf("%s is not malicious", version)
		}
	}
	// "Fixed" in a malware record is no reason to hurry
	if (Known{"npm", []knownAdvisory{{"MAL-3", from(event{Introduced: "1.0.0"}, event{Fixed: "1.0.1"})}}}).Fixes("1.0.1") {
		t.Error("a malware record names a security fix")
	}
	if !wholePackage(whole.advisories[0].affected) || wholePackage(hijacked.advisories[0].affected) || wholePackage(hijacked.advisories[1].affected) {
		t.Error("wholePackage")
	}
	if (Known{}).Malicious("1") != "" || (Known{}).Fixes("1") {
		t.Error("the zero value knows something")
	}
}

func TestCompareKeepsMaliciousPackages(t *testing.T) {
	evil := Result{Package: Package{"npm", "evil", "1.0.0"}, Checked: true, Matches: []Match{{AdvisoryID: "MAL-1", WholePackage: true}}}
	var results []Result
	var names []string
	for range maxDifferences + 5 { // they must not push it off the list
		results = append(results, Result{Package: Package{"npm", "aaa", "1.0.0"}, Checked: true, Matches: []Match{{AdvisoryID: "GHSA-1"}}})
		names = append(names, "aaa")
	}
	// A scanner that reports it as well does not hide it
	c := compare(append(results, evil), append(names, "evil"), []ScannerFindings{{"OSV-Scanner", []ScannerFinding{{ID: "MAL-1", Package: "evil", Version: "1.0.0"}}}}, evil.Matches[0].Published)
	if len(c.Differences) != maxDifferences || c.Both != 1 {
		t.Fatalf("%d differences, %d both", len(c.Differences), c.Both)
	}
	if d := c.Differences[0]; d.Package != "evil" || d.Reason != ReasonMalicious || !d.WholePackage {
		t.Errorf("%+v", d)
	}
}
