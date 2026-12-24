package sbom

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsFile(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want bool
	}{
		"CycloneDX JSON":              {`{"bomFormat":"CycloneDX","components":[]}`, true},
		"format after the components": {` {"components":[{"name":"` + strings.Repeat("a", 9000) + `"}],"bomFormat":"CycloneDX"}`, true},
		"CycloneDX XML":               {`<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6">`, true},
		"SPDX JSON":                   {`{"spdxVersion":"SPDX-2.3"}`, true},
		"SPDX tag-value":              {"# made by x\nSPDXVersion: SPDX-2.3\n", true},
		"Syft":                        {`{"artifacts":[],"schema":{"version":"16","url":"https://raw.githubusercontent.com/anchore/syft/main/schema.json"}}`, true},
		"package.json":                {`{"name":"x","version":"1.0.0"}`, false},
		"the format in a nested file": {`{"name":"x","config":{"bomFormat":"CycloneDX"}}`, false},
		"a POM":                       {`<project xmlns="http://maven.apache.org/POM/4.0.0">`, false},
		"SPDX mentioned later":        {"FROM alpine\nSPDXVersion: SPDX-2.3\n", false},
		"cut off":                     {`{"components":[`, false},
		"empty":                       {"", false},
		"with a byte order mark":      {"\xef\xbb\xbf{\"bomFormat\":\"CycloneDX\"}", true},
		"an archive":                  {"\x1f\x8b\x08\x00", false},
	} {
		path := filepath.Join(t.TempDir(), "artifact")
		if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := IsFile(path); got != tc.want || err != nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

// An uploaded SBOM is its own package list. Syft would list nothing in it.
func TestGenerateFromAnSBOM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"a","version":"1","licenses":[{"license":{"id":"MIT"}}]}]}`
	r := &fakeRunner{out: cdx}
	g := fakeGenerator(t, r, nil)
	write(cdx)
	gen, err := g.Generate(context.Background(), path, "product.cdx.json", "generic")
	if err != nil || string(gen.Data) != cdx || gen.GeneratorID() != ToolSupplied || len(gen.Doc.Components[0].Licenses) != 1 {
		t.Fatalf("CycloneDX: %+v %v", gen, err)
	}
	write(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"1"}]}`)
	if gen, err = g.Generate(context.Background(), path, "product.spdx.json", "generic"); err != nil || gen.Doc.Format != FormatSPDX {
		t.Errorf("SPDX: %+v %v", gen, err)
	}
	if len(r.args) != 0 {
		t.Errorf("syft ran for a JSON SBOM: %v", r.args)
	}
	write(`<bom xmlns="http://cyclonedx.org/schema/bom/1.5"></bom>`)
	if _, err = g.Generate(context.Background(), path, "bom.xml", "generic"); err != nil || len(r.args) != 1 || r.args[0][0] != "convert" {
		t.Errorf("XML: %v %v", r.args, err)
	}
}

// Syft reads a POM only under the name pom.xml.
func TestGenerateFromAPOM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "artifact")
	if err := os.WriteFile(path, []byte("<project/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &fakeRunner{out: `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"a"}]}`}
	if _, err := fakeGenerator(t, r, nil).Generate(context.Background(), path, "app-1.0.POM", "maven"); err != nil {
		t.Fatal(err)
	}
	if got := filepath.Base(r.args[0][1]); got != "pom.xml" {
		t.Errorf("syft was given %s", got)
	}
}

func TestSPDXSubjectIsNoComponent(t *testing.T) {
	doc := func(purl, relations string) string {
		return `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"SPDXID":"SPDXRef-root","name":"product"` + purl +
			`},{"SPDXID":"SPDXRef-a","name":"a","versionInfo":"1"}],"relationships":[` + relations + `]}`
	}
	const root = `{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-root"}`
	const other = `,{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-a"}`
	for name, tc := range map[string]struct {
		text string
		want int
	}{
		"one subject":             {doc("", root), 1},
		"a subject with a purl":   {doc(`,"externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/product@1"}]`, root), 2},
		"every package described": {doc("", root+other), 2},
		"no subject":              {doc("", ""), 2},
		"nothing but the subject": {`{"spdxVersion":"SPDX-2.3","documentDescribes":["SPDXRef-root"],"packages":[{"SPDXID":"SPDXRef-root","name":"product"}]}`, 1},
	} {
		if got, err := Parse([]byte(tc.text)); err != nil || len(got.Components) != tc.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}
