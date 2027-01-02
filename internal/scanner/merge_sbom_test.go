package scanner

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestMergedSBOM(t *testing.T) {
	read := func(components, metadata string) *SBOMPackages {
		t.Helper()
		p, err := ReadSBOMPackages([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{` + metadata + `},"components":[` + components + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	lodash := `{"type":"library","bom-ref":"%","name":"lodash","version":"4.17.4","purl":"pkg:npm/lodash@4.17.4",
		"properties":[{"name":"syft:location:0:path","value":"/%"},{"name":"syft:package:type","value":"npm"}]}`
	a := read(strings.ReplaceAll(lodash, "%", "a")+`,{"type":"file","name":"/etc/x"}`, "")
	b := read(`{"type":"container","name":"box","components":[`+strings.ReplaceAll(lodash, "%", "b")+`]},
		{"type":"library","name":"lodash","version":"4.17.4","cpe":"cpe:2.3:a:other:lodash:4.17.4:*:*:*:*:*:*:*"}`,
		`"component":{"type":"application","name":"app","version":"1"}`)

	m := &MergedSBOM{}
	pa, pb := m.Add(a), m.Add(b)
	// The same package at two places is one; with another CPE it is not
	if len(pa) != 1 || len(pb) != 3 || pb[0] != pa[0] || m.Len() != 3 {
		t.Fatalf("places %v %v of %d", pa, pb, m.Len())
	}
	doc, err := m.Document("")
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Components []map[string]any }
	if err := json.Unmarshal(doc, &out); err != nil || len(out.Components) != 3 || out.Components[0]["bom-ref"] != "merged-0" {
		t.Fatalf("%v: %s", err, doc)
	}
	if strings.Contains(string(doc), "location") || !strings.Contains(string(doc), "syft:package:type") {
		t.Errorf("properties: %s", doc)
	}

	found, err := m.Findings([]Vulnerability{{ID: "CVE-1", PackageRef: "merged-0"}, {ID: "CVE-2", PackageRef: "merged-2"}})
	if err != nil || len(found[0]) != 1 || found[2][0].ID != "CVE-2" {
		t.Errorf("%v, %v", found, err)
	}
	// A finding that cannot be assigned must not get lost
	for _, ref := range []string{"", "merged-3", "merged--1", "1f3a"} {
		if _, err := m.Findings([]Vulnerability{{ID: "CVE-1", PackageRef: ref}}); err == nil {
			t.Errorf("a finding in %q was accepted", ref)
		}
	}

	// Packages of another distribution have other vulnerabilities
	osOf := func(version string) string {
		return read(`{"bom-ref":"x`+version+`","type":"operating-system","name":"debian","version":"`+version+`"}`, "").Distro
	}
	if osOf("11") == osOf("12") || osOf("11") == "" || a.Distro != "" {
		t.Error("distributions are not told apart")
	}
	// Two tools can write the same one with the fields in another order
	same := read(`{"swid":{"version":"11","name":"debian"},"type":"operating-system","name":"debian","version":"11"}`, "")
	if same.Distro != read(`{"version":"11","name":"debian","type":"operating-system","swid":{"name":"debian","version":"11"}}`, "").Distro {
		t.Error("the order of the fields makes another distribution")
	}
	if doc, err = m.Document(osOf("11")); err != nil || !strings.Contains(string(doc), `"operating-system"`) {
		t.Errorf("%v: %s", err, doc)
	}

	for _, doc := range []string{`{"spdxVersion":"SPDX-2.3"}`, `<bom/>`, `{"bomFormat":"CycloneDX"}`,
		`{"bomFormat":"CycloneDX","components":[{"type":"new-type","name":"x"}]}`} {
		if _, err := ReadSBOMPackages([]byte(doc)); !errors.Is(err, ErrNotMergeable) {
			t.Errorf("%s: %v", doc, err)
		}
	}
}
