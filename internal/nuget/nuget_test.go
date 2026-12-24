package nuget

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestNormalizeVersion(t *testing.T) {
	for in, want := range map[string]string{
		"1.0":                "1.0.0",
		"1.00.01":            "1.0.1",
		"1.0.0.0":            "1.0.0",
		"1.0.0.4":            "1.0.0.4",
		"1.0.0-Beta.1":       "1.0.0-Beta.1",
		"1.0.0-beta+sha.abc": "1.0.0-beta",
		" 2.3.4 ":            "2.3.4",
	} {
		got, err := NormalizeVersion(in)
		if err != nil || got != want {
			t.Errorf("NormalizeVersion(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "1", "v1.0.0", "1.0.0-", "1.0.0/../x", "99999999999.0.0"} {
		if _, err := NormalizeVersion(bad); err == nil {
			t.Errorf("NormalizeVersion(%q) accepted", bad)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	ordered := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.2.0", "1.10.0", "2.0.0"}
	for i := 0; i+1 < len(ordered); i++ {
		if c := CompareVersions(ordered[i], ordered[i+1]); c != -1 {
			t.Errorf("CompareVersions(%s, %s) = %d, want -1", ordered[i], ordered[i+1], c)
		}
		if c := CompareVersions(ordered[i+1], ordered[i]); c != 1 {
			t.Errorf("CompareVersions(%s, %s) = %d, want 1", ordered[i+1], ordered[i], c)
		}
	}
	if CompareVersions("1.0.0-RC", "1.0.0-rc") != 0 || CompareVersions("1.0", "1.0.0.0") != 0 {
		t.Error("equal versions must compare equal")
	}
	if !IsPrerelease("1.0.0-rc.1") || IsPrerelease("1.0.0") || !IsSemVer2("1.0.0-rc.1") || !IsSemVer2("1.0.0+meta") || IsSemVer2("1.0.0-rc1") {
		t.Error("prerelease / SemVer 2.0 detection")
	}
}

func TestMinVersion(t *testing.T) {
	for r, want := range map[string]string{
		"13.0.1":        "13.0.1",
		"[13.0.1, )":    "13.0.1",
		"[1.0,2.0)":     "1.0.0",
		"[1.2.3]":       "1.2.3",
		"(1.0,)":        "",
		"(,2.0]":        "",
		"":              "",
		"not a version": "",
	} {
		if got := (Dependency{Range: r}).MinVersion(); got != want {
			t.Errorf("MinVersion(%q) = %q, want %q", r, got, want)
		}
	}
}

const testNuspec = `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata minClientVersion="4.1">
    <id>Contoso.Utils</id>
    <version>1.02.0</version>
    <authors>Contoso, Fabrikam</authors>
    <description>Utilities</description>
    <license type="expression">MIT</license>
    <repository type="git" url="https://example.com/contoso.git" commit="abc123" />
    <tags>util tools</tags>
    <packageTypes><packageType name="Dependency" /></packageTypes>
    <dependencies>
      <group targetFramework="net8.0">
        <dependency id="Newtonsoft.Json" version="[13.0.1, )" />
      </group>
      <group targetFramework="netstandard2.0" />
    </dependencies>
  </metadata>
</package>`

func TestParseNuspec(t *testing.T) {
	m, err := ParseNuspec(strings.NewReader(testNuspec))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "Contoso.Utils" || m.Version != "1.02.0" || m.LicenseExpression != "MIT" || m.RepositoryCommit != "abc123" || m.MinClientVersion != "4.1" {
		t.Errorf("manifest = %+v", m)
	}
	if len(m.Dependencies) != 1 || m.Dependencies[0].ID != "Newtonsoft.Json" || m.Dependencies[0].TargetFramework != "net8.0" {
		t.Errorf("dependencies = %+v", m.Dependencies)
	}
	if strings.Join(m.Frameworks, ",") != "net8.0,netstandard2.0" || strings.Join(m.PackageTypes, ",") != "Dependency" {
		t.Errorf("frameworks %v, package types %v", m.Frameworks, m.PackageTypes)
	}
	// Old flat dependency lists
	flat := `<package><metadata><id>A</id><version>1.0.0</version><dependencies><dependency id="B" version="2.0" /></dependencies></metadata></package>`
	if m, err := ParseNuspec(strings.NewReader(flat)); err != nil || len(m.Dependencies) != 1 || m.Dependencies[0].ID != "B" {
		t.Errorf("flat dependencies: %+v %v", m, err)
	}
	for name, doc := range map[string]string{
		"doctype":    `<!DOCTYPE package [<!ENTITY x "y">]><package><metadata><id>A</id><version>1.0.0</version></metadata></package>`,
		"no id":      `<package><metadata><version>1.0.0</version></metadata></package>`,
		"bad id":     `<package><metadata><id>../evil</id><version>1.0.0</version></metadata></package>`,
		"bad ver":    `<package><metadata><id>A</id><version>latest</version></metadata></package>`,
		"not xml":    `{"id":"A"}`,
		"truncated":  `<package><metadata><id>A</id>`,
		"wrong root": `<html><body/></html>`,
	} {
		if _, err := ParseNuspec(strings.NewReader(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// buildPackage zips files (name -> content) into a .nupkg.
func buildPackage(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOpen(t *testing.T) {
	data := buildPackage(t, map[string]string{
		"Contoso.Utils.nuspec":                    testNuspec,
		".signature.p7s":                          "sig",
		"lib/net8.0/Contoso.Utils.dll":            "MZ",
		"tools/init.ps1":                          "Write-Host hi",
		"tools/net45/install.ps1":                 "Write-Host install",
		"build/Contoso.Utils.targets":             "<Project />",
		"buildTransitive/net8.0/Contoso.props":    "<Project />",
		"content/readme.txt":                      "hello",
		"build/net8.0/not-msbuild.txt":            "x",
		"buildMultiTargeting/Contoso.Utils.props": "<Project />",
	})
	p, err := Open(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Manifest.ID != "Contoso.Utils" || !p.Signed || p.NuspecName != "Contoso.Utils.nuspec" {
		t.Errorf("package = %+v", p)
	}
	kinds := map[string]ExecutionKind{}
	for _, f := range p.ExecutableFiles() {
		kinds[f.Path] = f.Kind
	}
	want := map[string]ExecutionKind{
		"tools/init.ps1":                          InitScript,
		"tools/net45/install.ps1":                 InstallScript,
		"build/Contoso.Utils.targets":             MSBuildImport,
		"buildTransitive/net8.0/Contoso.props":    MSBuildImport,
		"buildMultiTargeting/Contoso.Utils.props": MSBuildImport,
	}
	if len(kinds) != len(want) {
		t.Errorf("executable files = %v", kinds)
	}
	for path, k := range want {
		if kinds[path] != k {
			t.Errorf("%s: kind %q, want %q", path, kinds[path], k)
		}
	}
	if a := p.Assemblies(); len(a) != 1 || a[0] != "lib/net8.0/Contoso.Utils.dll" {
		t.Errorf("assemblies = %v", a)
	}
	if b, err := p.ReadFile("tools/init.ps1", 5); !IsTruncated(err) || string(b) != "Write" {
		t.Errorf("ReadFile limit: %q %v", b, err)
	}
	if PURL("Contoso.Utils", "1.2.0") != "pkg:nuget/Contoso.Utils@1.2.0" {
		t.Error("purl")
	}
}

func TestOpenRefusesBadPackages(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no nuspec":      {"lib/a.dll": "MZ"},
		"two nuspecs":    {"a.nuspec": testNuspec, "b.nuspec": testNuspec},
		"traversal":      {"a.nuspec": testNuspec, "../evil.ps1": "x"},
		"absolute":       {"a.nuspec": testNuspec, "/etc/passwd": "x"},
		"drive letter":   {"a.nuspec": testNuspec, "C:/evil": "x"},
		"backslash up":   {"a.nuspec": testNuspec, `lib\..\..\evil`: "x"},
		"invalid nuspec": {"a.nuspec": "<package/>"},
	} {
		data := buildPackage(t, files)
		if _, err := Open(bytes.NewReader(data), int64(len(data))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Open(strings.NewReader("not a zip"), 9); err == nil {
		t.Error("non-zip accepted")
	}
	// A nuspec in a subdirectory is not the package manifest
	data := buildPackage(t, map[string]string{"content/a.nuspec": testNuspec})
	if _, err := Open(bytes.NewReader(data), int64(len(data))); err == nil {
		t.Error("nested nuspec accepted as manifest")
	}
}
