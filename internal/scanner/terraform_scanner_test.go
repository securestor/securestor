package scanner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func tfPackage(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(content))
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("close failed")
	}
	return buf.Bytes()
}

// hostileModule calls modules from everywhere a scanner must not go.
func hostileModule(server string) map[string]string {
	return map[string]string{
		"main.tf": `module "own" { source = "./modules/net" }
module "git" { source = "git::` + server + `/a.git" }
module "http" { source = "` + server + `/b.tar.gz" }
module "registry" { source = "` + strings.TrimPrefix(server, "http://") + `/a/b/c" }
module "outside" { source = "./modules/../../other" }
module "absolute" { source = "/etc" }
module "escaped" { source = "\u002e./other" }
module "variable" { source = "./${var.x}" }
module "heredoc" {
  source = <<E
../other
E
}
`,
		"modules/net/up.tf":  `module "up" { source = "../../../other" }` + "\n" + `module "root" { source = "../b" }`,
		"modules/b/main.tf":  `variable "b" {}`,
		"more.tf.json":       `{"module":{"own2":{"source":"./modules/b"},"j":{"source":"` + server + `/c.zip"}}, "module":{"k":[{"source":"git::` + server + `/d.git"}],"own2":{"source":"./modules/b"}}}`,
		"examples/x/main.tf": `module "e" { source = "` + server + `/e.zip" }`,
		"notes.txt":          "x",
	}
}

func TestTerraformStagingKeepsOnlyOwnModules(t *testing.T) {
	dir := t.TempDir()
	m, err := stageTerraform(context.Background(), bytes.NewReader(tfPackage(t, hostileModule("http://evil.test"))), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.findings) != 0 || m.files != 4 {
		t.Errorf("staged = %+v", m)
	}
	all := ""
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := os.ReadFile(p)
			all += "\n" + p + "\n" + string(b)
		}
		return nil
	})
	for _, bad := range []string{"evil.test", "other", "/etc", "u002e", "var.x", "examples", "notes"} {
		if strings.Contains(strings.ReplaceAll(all, dir, ""), bad) {
			t.Errorf("%q is in the copy:%s", bad, all)
		}
	}
	for _, good := range []string{`"own"`, `"root"`, `"own2"`} {
		if !strings.Contains(all, good) {
			t.Errorf("%s is missing:%s", good, all)
		}
	}
	if len(m.external) < 8 {
		t.Errorf("external = %q", m.external)
	}
}

func TestTerraformReportsPrograms(t *testing.T) {
	m, err := stageTerraform(context.Background(), bytes.NewReader(tfPackage(t, map[string]string{
		"main.tf":   "variable \"a\" {}\n\ndata \"external\" \"x\" {\n  program = [\"sh\"]\n}\nresource \"null_resource\" \"y\" {\n  provisioner \"local-exec\" {\n    command = \"id\"\n  }\n}\n",
		"b.tf.json": `{"data":{"external":{"x":{}}},"resource":[{"null_resource":{"y":[{"provisioner":[{"local-exec":{"command":"id"}}]}]}}]}`,
		"broken.tf": `resource "a" {`,
	})), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range m.findings {
		got[f.ID+" "+f.Package]++
	}
	for want, n := range map[string]int{"TF-EXEC main.tf:3": 1, "TF-EXEC main.tf:7": 1, "TF-EXEC b.tf.json": 2, "TF-SYNTAX broken.tf": 1} {
		if got[want] != n {
			t.Errorf("%s: %d, want %d (%v)", want, got[want], n, got)
		}
	}
}

// The parser would exhaust the stack on these, which ends the process.
func TestTerraformDeepNestingIsRefused(t *testing.T) {
	n := tfMaxFileBytes - 100
	for name, text := range map[string]string{
		"parentheses": "a = " + strings.Repeat("(", n), "not": "a = " + strings.Repeat("!", n) + "1\n",
		"minus": "a = " + strings.Repeat("-", n) + "1\n", "blocks": strings.Repeat("a {\n", n/4),
		"templates": "a = " + strings.Repeat(`"${`, n/3), "conditions": "a = " + strings.Repeat("a?b:", n/4) + "c\n",
		"lists": "a = " + strings.Repeat("[", n/2) + strings.Repeat("]", n/2) + "\n", "mixed": "a = " + strings.Repeat("(}", n/2),
		"directives": `a = "` + strings.Repeat("%{if a}", n/7) + "\"\n", "calls": "a = " + strings.Repeat("f(", n/2),
	} {
		f := &tfFile{name: "a.tf", out: &stagedTerraform{}, external: map[string]bool{}}
		if _, err := f.hcl([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Long but flat text is fine
	f := &tfFile{name: "a.tf", out: &stagedTerraform{}, external: map[string]bool{}}
	flat := strings.Repeat("resource \"a\" \"b\" {\n  x = [\"${var.a}-b\", -1, !true ? 1 : 2]\n}\n", 2000)
	if _, err := f.hcl([]byte(flat)); err != nil {
		t.Errorf("flat: %v", err)
	}
}

func TestTerraformScanReachesNothingOutside(t *testing.T) {
	s := NewTerraformScanner()
	if !s.IsAvailable() {
		t.Skip("trivy is not installed")
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	defer server.Close()
	t.Setenv("TRIVY_CACHE_DIR", t.TempDir())
	files := hostileModule(server.URL)
	files["modules/net/main.tf"] = "resource \"aws_security_group_rule\" \"a\" {\n  type = \"ingress\"\n  from_port = 22\n  to_port = 22\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n"
	path := filepath.Join(t.TempDir(), "module")
	if err := os.WriteFile(path, tfPackage(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := s.Scan(context.Background(), path, "terraform")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range r.Vulnerabilities {
		found = found || v.ID == "AWS-0107" && strings.HasPrefix(v.Package, "modules/net/main.tf:")
	}
	if !found {
		t.Errorf("the open port was not found: %+v", r.Vulnerabilities)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("the scan made %d requests", n)
	}
}

func TestParseTrivyConfig(t *testing.T) {
	v, err := parseTrivyConfig([]byte(`{"Results":[{"Target":"main.tf","Misconfigurations":[{"ID":"AWS-0086","Title":"T","Message":"M","Resolution":"R","Severity":"HIGH","PrimaryURL":"https://x","CauseMetadata":{"Resource":"aws_s3_bucket.b","StartLine":7}}]}]}`))
	if err != nil || len(v) != 1 || v[0].Package != "main.tf:7" || v[0].Severity != "HIGH" || v[0].Description != "main.tf:7 (aws_s3_bucket.b): M. Fix: R" || v[0].References[0] != "https://x" {
		t.Errorf("%+v %v", v, err)
	}
	if _, err := parseTrivyConfig([]byte("oops")); err == nil {
		t.Error("a broken report was accepted")
	}
}

// A provider is a program: it is scanned like other programs, and has no configuration.
func TestTerraformProviderIsScannedAsProgram(t *testing.T) {
	file := func(content []byte) string {
		path := filepath.Join(t.TempDir(), "upload")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	provider, module := file([]byte("PK\x03\x04...")), file(tfPackage(t, map[string]string{"main.tf": ""}))
	if got := terraformScanType(provider, "terraform"); got != "generic" {
		t.Errorf("provider scanned as %s", got)
	}
	if got := terraformScanType(module, "terraform"); got != "terraform" {
		t.Errorf("module scanned as %s", got)
	}
	if got := terraformScanType(provider, "npm"); got != "npm" {
		t.Errorf("another .zip file scanned as %s", got)
	}
	// A workflow of the organisation can name this scanner for the whole type
	if res, err := NewTerraformScanner().Scan(context.Background(), provider, "terraform"); err != nil || len(res.Vulnerabilities) != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}
