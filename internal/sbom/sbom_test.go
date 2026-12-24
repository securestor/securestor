package sbom

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cdx = `{
  "bomFormat": "CycloneDX", "specVersion": "1.5",
  "metadata": {"component": {"type": "firmware", "name": "gateway-fw", "version": "2.1.0"}},
  "components": [
    {"type": "library", "name": "openssl", "version": "3.0.13", "purl": "pkg:generic/openssl@3.0.13",
     "supplier": {"name": "OpenSSL Project"}, "licenses": [{"license": {"id": "Apache-2.0"}}],
     "components": [{"type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:generic/zlib@1.3.1"}]},
    {"type": "library", "name": "busybox", "version": "1.36.1", "licenses": [{"expression": "GPL-2.0-only"}]},
    {"type": "library", "name": "openssl", "version": "3.0.13", "purl": "pkg:generic/openssl@3.0.13"}
  ]
}`

const spdx = `{
  "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "gateway-fw",
  "packages": [
    {"name": "mbedtls", "SPDXID": "SPDXRef-1", "versionInfo": "3.5.0", "supplier": "Organization: Arm",
     "licenseConcluded": "Apache-2.0",
     "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:generic/mbedtls@3.5.0"}]},
    {"name": "lwip", "SPDXID": "SPDXRef-2", "licenseConcluded": "NOASSERTION", "supplier": "NOASSERTION"}
  ]
}`

func TestParseCycloneDX(t *testing.T) {
	doc, err := Parse([]byte(cdx))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != FormatCycloneDX || doc.SpecVersion != "1.5" {
		t.Fatalf("format/spec = %s/%s", doc.Format, doc.SpecVersion)
	}
	// openssl is listed twice and must be de-duplicated; nested zlib must be flattened.
	if len(doc.Components) != 3 {
		t.Fatalf("components = %d, want 3: %+v", len(doc.Components), doc.Components)
	}
	if doc.MissingPURL != 1 || doc.MissingVersion != 0 {
		t.Errorf("missing purl/version = %d/%d, want 1/0", doc.MissingPURL, doc.MissingVersion)
	}
	var openssl Component
	for _, c := range doc.Components {
		if c.Name == "openssl" {
			openssl = c
		}
	}
	if openssl.Supplier != "OpenSSL Project" || len(openssl.Licenses) != 1 || openssl.Licenses[0] != "Apache-2.0" {
		t.Errorf("openssl = %+v", openssl)
	}
	if len(doc.SHA256) != 64 || doc.Size != len(cdx) {
		t.Errorf("hash/size = %q/%d", doc.SHA256, doc.Size)
	}
}

func TestParseSPDX(t *testing.T) {
	doc, err := Parse([]byte(spdx))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Format != FormatSPDX || doc.SpecVersion != "2.3" || len(doc.Components) != 2 {
		t.Fatalf("doc = %+v", doc)
	}
	for _, c := range doc.Components {
		switch c.Name {
		case "mbedtls":
			if c.PURL != "pkg:generic/mbedtls@3.5.0" || c.Supplier != "Arm" || c.Licenses[0] != "Apache-2.0" {
				t.Errorf("mbedtls = %+v", c)
			}
		case "lwip":
			if c.Supplier != "" || len(c.Licenses) != 0 {
				t.Errorf("NOASSERTION must not leak into lwip: %+v", c)
			}
		}
	}
}

func TestParseAcceptsUTF8BOM(t *testing.T) {
	if _, err := Parse(append([]byte("\xef\xbb\xbf"), cdx...)); err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"not json":            `<bom/>`,
		"unknown format":      `{"foo": "bar"}`,
		"wrong bomFormat":     `{"bomFormat": "Other", "specVersion": "1.5", "components": [{"name": "a"}]}`,
		"old specVersion":     `{"bomFormat": "CycloneDX", "specVersion": "1.1", "components": [{"name": "a"}]}`,
		"no components":       `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}`,
		"unnamed component":   `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "version": "1"}]}`,
		"components not list": `{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": "x"}`,
		"spdx 3":              `{"spdxVersion": "SPDX-3.0", "packages": [{"name": "a"}]}`,
		"spdx no packages":    `{"spdxVersion": "SPDX-2.3", "packages": []}`,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestParseLimits(t *testing.T) {
	if _, err := Parse(make([]byte, MaxDocumentBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize document: err = %v, want ErrTooLarge", err)
	}

	var deep strings.Builder
	deep.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":`)
	for i := 0; i < maxNestingDepth+2; i++ {
		deep.WriteString(`[{"name":"c","version":"` + fmt.Sprint(i) + `","components":`)
	}
	deep.WriteString(`[]`)
	for i := 0; i < maxNestingDepth+2; i++ {
		deep.WriteString(`}]`)
	}
	deep.WriteString(`}`)
	if _, err := Parse([]byte(deep.String())); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deeply nested document: err = %v, want ErrInvalid", err)
	}
}

func TestParseTooManyComponents(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[`)
	for i := 0; i <= MaxComponents; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"name":"c%d","version":"1"}`, i)
	}
	b.WriteString(`]}`)
	if b.Len() > MaxDocumentBytes {
		t.Skip("test document exceeds the size limit before the component limit applies")
	}
	if _, err := Parse([]byte(b.String())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

type entry struct {
	name    string
	body    string
	symlink bool
}

func writeZip(t *testing.T, entries ...entry) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.symlink {
			h.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "fw.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFindInZip(t *testing.T) {
	p := writeZip(t,
		entry{name: "firmware.bin", body: "\x7fELF"},
		entry{name: "vendor/lib/sbom.json", body: spdx},
		entry{name: "sbom.cdx.json", body: cdx},
	)
	found, err := FindInZip(p)
	if err != nil {
		t.Fatal(err)
	}
	if found.Path != "sbom.cdx.json" || found.Doc.Format != FormatCycloneDX {
		t.Fatalf("expected the root-level CycloneDX SBOM, got %s (%s)", found.Path, found.Doc.Format)
	}
	if string(found.Data) != cdx {
		t.Error("Data must be the original bytes so the stored hash matches the publisher's file")
	}
}

func TestFindInZipFallsBackToNextCandidate(t *testing.T) {
	p := writeZip(t,
		entry{name: "sbom.json", body: "garbage"},
		entry{name: "docs/product.spdx.json", body: spdx},
	)
	found, err := FindInZip(p)
	if err != nil {
		t.Fatal(err)
	}
	if found.Path != "docs/product.spdx.json" {
		t.Fatalf("path = %s", found.Path)
	}
}

func TestFindInZipNotFound(t *testing.T) {
	p := writeZip(t, entry{name: "firmware.bin", body: "data"}, entry{name: "config.json", body: "{}"})
	if _, err := FindInZip(p); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}

	notZip := filepath.Join(t.TempDir(), "fw.bin")
	if err := os.WriteFile(notZip, []byte("\x7fELF not a zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FindInZip(notZip); !errors.Is(err, ErrNotFound) {
		t.Fatalf("non-zip: err = %v, want ErrNotFound", err)
	}
}

func TestFindInZipPresentButInvalid(t *testing.T) {
	p := writeZip(t, entry{name: "sbom.json", body: `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`})
	_, err := FindInZip(p)
	if !errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrInvalid (and not ErrNotFound)", err)
	}
	if !strings.Contains(err.Error(), "sbom.json") {
		t.Errorf("error should name the offending entry: %v", err)
	}
}

func TestFindInZipIgnoresUnsafeEntries(t *testing.T) {
	p := writeZip(t,
		entry{name: "../sbom.json", body: cdx},
		entry{name: "/etc/sbom.json", body: cdx},
		entry{name: "a/../../sbom.json", body: cdx},
		entry{name: `evil\sbom.json`, body: cdx},
		entry{name: "link/sbom.json", body: "/etc/passwd", symlink: true},
		entry{name: "folder.cdx.json/", body: ""},
	)
	if _, err := FindInZip(p); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unsafe entries must be ignored, got err = %v", err)
	}
}

func TestFindInZipOversizedEntry(t *testing.T) {
	// Zeros compress to a tiny archive, so this is a real zip-bomb shaped entry.
	p := writeZip(t, entry{name: "sbom.json", body: strings.Repeat("0", MaxDocumentBytes+1024)})
	if _, err := FindInZip(p); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}
