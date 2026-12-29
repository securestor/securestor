package sbom

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/deb/debtest"
)

const genDoc = `{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:1",
 "metadata":{"tools":{"components":[{"type":"application","author":"anchore","name":"syft","version":"1.18.1"}]}},
 "components":[{"type":"library","name":"commons-io","version":"2.11.0","purl":"pkg:maven/commons-io/commons-io@2.11.0"}]}`

const genDocLegacyTools = `{"bomFormat":"CycloneDX","specVersion":"1.4",
 "metadata":{"tools":[{"vendor":"anchore","name":"syft","version":"v0.90.0"}]},
 "components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`

const genDocEmpty = `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`

// fakeSyftEnv makes the test binary behave as syft (see TestMain), so ExecRunner is
// exercised against a real child process.
const fakeSyftEnv = "SYFT_SECURESTOR_TEST_FAKE" // SYFT_* is passed through by childEnv

func TestMain(m *testing.M) {
	if mode := os.Getenv(fakeSyftEnv); mode != "" {
		os.Exit(fakeSyft(mode, os.Args[1:]))
	}
	os.Exit(m.Run())
}

func fakeSyft(mode string, args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage")
		return 2
	}
	if _, err := os.Stat(args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "missing input:", err)
		return 1
	}
	switch mode {
	case "ok":
		fmt.Print(genDoc)
	case "nested":
		if _, err := os.Stat(filepath.Join(args[1], "inner.zip", "package-lock.json")); err != nil || strings.Join(args[len(args)-2:], " ") != "--source-name release.zip" {
			fmt.Fprintln(os.Stderr, args, err)
			return 1
		}
		fmt.Print(genDoc)
	case "deb":
		if !strings.HasSuffix(strings.Join(args, " "), " --source-name app_1.0_all.deb --select-catalogers +javascript-package-cataloger") {
			fmt.Fprintln(os.Stderr, args)
			return 1
		}
		fmt.Print(genDoc)
	case "legacy":
		if args[0] == "scan" {
			fmt.Fprintln(os.Stderr, `unknown command "scan" for "syft"`)
			return 1
		}
		fmt.Print(genDocLegacyTools)
	case "sleep":
		time.Sleep(30 * time.Second)
		fmt.Print(genDoc)
	case "flood":
		chunk := strings.Repeat("x", 64<<10)
		for i := 0; i < 1<<12; i++ {
			if _, err := fmt.Print(chunk); err != nil {
				return 1
			}
		}
	case "env":
		// Fail if application secrets leaked into the child environment.
		if os.Getenv("SECURESTOR_TEST_SECRET") != "" || os.Getenv("SYFT_CHECK_FOR_APP_UPDATE") != "false" {
			fmt.Fprintln(os.Stderr, "unexpected environment")
			return 1
		}
		fmt.Print(genDoc)
	case "fail":
		fmt.Fprintln(os.Stderr, "boom: cannot catalog")
		return 1
	}
	return 0
}

func artifactFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "artifact-1-2")
	if err := os.WriteFile(p, []byte("PK\x03\x04not really a jar"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func execGenerator(t *testing.T, mode string, mut func(*GeneratorConfig)) *Generator {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeSyftEnv, mode)
	cfg := GeneratorConfig{Enabled: true, Binary: exe, Timeout: 20 * time.Second, TempDir: t.TempDir()}
	if mut != nil {
		mut(&cfg)
	}
	return NewGenerator(cfg, nil)
}

func TestGenerateSuccessExec(t *testing.T) {
	g := execGenerator(t, "ok", nil)
	got, err := g.Generate(context.Background(), artifactFile(t), "lib-1.0", "maven")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got.Tool != ToolSyft || got.ToolVersion != "1.18.1" || got.GeneratorID() != "syft@1.18.1" {
		t.Fatalf("tool = %q %q", got.Tool, got.ToolVersion)
	}
	if got.Doc.Format != FormatCycloneDX || len(got.Doc.Components) != 1 || len(got.SHA256()) != 64 {
		t.Fatalf("doc = %+v", got.Doc)
	}
	if GenerationStatus(nil) != GenStatusGenerated || got.Metadata()["sha256"] != got.SHA256() {
		t.Fatal("metadata mismatch")
	}
}

func TestGenerateStagingRemovedAndEnvMinimal(t *testing.T) {
	t.Setenv("SECURESTOR_TEST_SECRET", "hunter2")
	tmp := t.TempDir()
	g := execGenerator(t, "env", func(c *GeneratorConfig) { c.TempDir = tmp })
	if _, err := g.Generate(context.Background(), artifactFile(t), "x.jar", "maven"); err != nil {
		t.Fatalf("Generate: %v", err)
	}
	entries, _ := os.ReadDir(tmp)
	if len(entries) != 0 {
		t.Fatalf("staging directory left behind: %v", entries)
	}
}

func TestGenerateOpensArchivesInside(t *testing.T) {
	pack := func(name string, data []byte) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(data)
		w.Close()
		return b.Bytes()
	}
	p := filepath.Join(t.TempDir(), "artifact-1-2")
	if err := os.WriteFile(p, pack("inner.zip", pack("package-lock.json", []byte("{}"))), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	g := execGenerator(t, "nested", func(c *GeneratorConfig) { c.TempDir = tmp })
	if _, err := g.Generate(context.Background(), p, "release.zip", "generic"); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Fatalf("staging directory left behind: %v", entries)
	}
}

// npm packages in a Debian package have no lock file: Syft lists them only when told to.
func TestGenerateDebianPackage(t *testing.T) {
	p := filepath.Join(t.TempDir(), "artifact-1-2")
	data := debtest.Build(debtest.Control("app", "1.0", "all"), map[string]string{"./node_modules/a/package.json": "{}"}, "gz")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := execGenerator(t, "deb", nil).Generate(context.Background(), p, "app_1.0_all.deb", "apt"); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateLegacyFallback(t *testing.T) {
	g := execGenerator(t, "legacy", nil)
	got, err := g.Generate(context.Background(), artifactFile(t), "pkg.tgz", "npm")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if got.ToolVersion != "0.90.0" || got.Doc.SpecVersion != "1.4" {
		t.Fatalf("got %q %q", got.ToolVersion, got.Doc.SpecVersion)
	}
}

func TestGenerateTimeoutExec(t *testing.T) {
	g := execGenerator(t, "sleep", func(c *GeneratorConfig) { c.Timeout = 300 * time.Millisecond })
	start := time.Now()
	_, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrGenerationTimeout) || GenerationStatus(err) != GenStatusTimeout {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("child was not killed promptly")
	}
}

func TestGenerateOversizedOutputExec(t *testing.T) {
	g := execGenerator(t, "flood", func(c *GeneratorConfig) { c.MaxOutputBytes = 1 << 20 })
	_, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrOutputTooLarge) || GenerationStatus(err) != GenStatusTooLarge {
		t.Fatalf("err = %v", err)
	}
}

func TestGenerateFailureExec(t *testing.T) {
	g := execGenerator(t, "fail", nil)
	_, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrGenerationFailed) || !strings.Contains(err.Error(), "boom") || GenerationStatus(err) != GenStatusFailed {
		t.Fatalf("err = %v", err)
	}
}

func TestGenerateMissingBinary(t *testing.T) {
	g := NewGenerator(GeneratorConfig{Enabled: true, TempDir: t.TempDir()}, nil)
	g.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	_, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrGeneratorUnavailable) || GenerationStatus(err) != GenStatusUnavailable {
		t.Fatalf("err = %v", err)
	}

	g = NewGenerator(GeneratorConfig{Enabled: true, Binary: filepath.Join(t.TempDir(), "nope"), TempDir: t.TempDir()}, nil)
	if _, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven"); !errors.Is(err, ErrGeneratorUnavailable) {
		t.Fatalf("explicit path: err = %v", err)
	}
	g = NewGenerator(GeneratorConfig{Enabled: true, Binary: "relative/syft", TempDir: t.TempDir()}, nil)
	if _, err := g.Generate(context.Background(), artifactFile(t), "a.jar", "maven"); !errors.Is(err, ErrGeneratorUnavailable) {
		t.Fatalf("relative path: err = %v", err)
	}
}

func TestGenerateDisabled(t *testing.T) {
	g := NewGenerator(GeneratorConfig{Enabled: false}, nil)
	if _, err := g.Generate(context.Background(), "/nonexistent", "", ""); !errors.Is(err, ErrGenerationDisabled) {
		t.Fatalf("err = %v", err)
	}
}

// fakeRunner is an in-process Runner.
type fakeRunner struct {
	out   string
	err   error
	block bool
	args  [][]string
}

func (f *fakeRunner) Run(ctx context.Context, _ string, args, _ []string, stdout, _ io.Writer) error {
	f.args = append(f.args, args)
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if _, err := io.WriteString(stdout, f.out); err != nil {
		return err
	}
	return f.err
}

func fakeGenerator(t *testing.T, r Runner, mut func(*GeneratorConfig)) *Generator {
	t.Helper()
	cfg := GeneratorConfig{Enabled: true, Timeout: 5 * time.Second, TempDir: t.TempDir()}
	if mut != nil {
		mut(&cfg)
	}
	g := NewGenerator(cfg, r)
	g.lookPath = func(string) (string, error) { return "/usr/local/bin/syft", nil }
	return g
}

func TestGenerateFakeRunner(t *testing.T) {
	r := &fakeRunner{out: genDoc}
	got, err := fakeGenerator(t, r, nil).Generate(context.Background(), artifactFile(t), "../../etc/passwd", "maven")
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(got.Doc.Components) != 1 {
		t.Fatalf("components = %d", len(got.Doc.Components))
	}
	a := r.args[0]
	if a[0] != "scan" || a[2] != "-o" || a[3] != "cyclonedx-json" || filepath.Base(a[1]) != "passwd.jar" || !filepath.IsAbs(a[1]) {
		t.Fatalf("args = %v", a)
	}
}

func TestGenerateFakeRunnerTimeout(t *testing.T) {
	r := &fakeRunner{block: true}
	_, err := fakeGenerator(t, r, func(c *GeneratorConfig) { c.Timeout = 50 * time.Millisecond }).
		Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrGenerationTimeout) {
		t.Fatalf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fakeGenerator(t, r, nil).Generate(ctx, artifactFile(t), "a.jar", "maven"); !errors.Is(err, context.Canceled) {
		t.Fatalf("parent cancel: err = %v", err)
	}
}

func TestGenerateFakeRunnerOversized(t *testing.T) {
	r := &fakeRunner{out: genDoc}
	_, err := fakeGenerator(t, r, func(c *GeneratorConfig) { c.MaxOutputBytes = 64 }).
		Generate(context.Background(), artifactFile(t), "a.jar", "maven")
	if !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestGenerateRejectsBadOutput(t *testing.T) {
	cases := map[string]struct {
		out  string
		want error
	}{
		"empty components": {genDocEmpty, ErrNoComponents},
		"no output":        {"  ", ErrGenerationFailed},
		"not json":         {"hello", ErrGenerationFailed},
		"spdx not cdx":     {`{"spdxVersion":"SPDX-2.3","packages":[{"name":"a"}]}`, ErrGenerationFailed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := fakeGenerator(t, &fakeRunner{out: tc.out}, nil).Generate(context.Background(), artifactFile(t), "a", "")
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if GenerationStatus(ErrNoComponents) != GenStatusEmpty {
		t.Fatal("empty status")
	}
}

func TestNewGenerated(t *testing.T) {
	g, err := NewGenerated([]byte(genDoc), ToolCdxgen)
	if err != nil || g.Tool != ToolCdxgen || g.GeneratorID() != ToolCdxgen {
		t.Fatalf("g=%+v err=%v", g, err)
	}
}

func TestStageName(t *testing.T) {
	zip := []byte("PK\x03\x04")
	gz := []byte{0x1f, 0x8b, 8}
	tarHead := make([]byte, 300)
	copy(tarHead[257:], "ustar")
	cases := []struct {
		hint, typ string
		head      []byte
		want      string
	}{
		{"commons-io-2.11.0.jar", "maven", zip, "commons-io-2.11.0.jar"},
		{"lib", "maven", zip, "lib.jar"},
		{"pkg", "npm", gz, "pkg.tgz"},
		{"chart", "helm", gz, "chart.tgz"},
		{"requests", "pypi", zip, "requests.whl"},
		{"requests", "pypi", gz, "requests.tar.gz"},
		{"nginx:1.25", "docker", tarHead, "nginx_1.25.tar"},
		{"../../etc/shadow", "generic", nil, "shadow"},
		{"-rf", "generic", zip, "rf.zip"},
		{"", "", nil, "artifact"},
		{"a b;$(x)", "generic", gz, "a_b___x_.tar.gz"},
	}
	for _, c := range cases {
		if got := StageName(c.hint, c.typ, c.head); got != c.want {
			t.Errorf("StageName(%q,%q) = %q, want %q", c.hint, c.typ, got, c.want)
		}
	}
}

func TestGeneratorConfigFromEnv(t *testing.T) {
	t.Setenv("SBOM_GENERATION_ENABLED", "false")
	t.Setenv("SBOM_TIMEOUT", "90s")
	t.Setenv("SBOM_MAX_BYTES", "1024")
	t.Setenv("SYFT_PATH", "/opt/syft")
	c := GeneratorConfigFromEnv("/tmp/x")
	if c.Enabled || c.Timeout != 90*time.Second || c.MaxOutputBytes != 1024 || c.Binary != "/opt/syft" || c.TempDir != "/tmp/x" {
		t.Fatalf("cfg = %+v", c)
	}
	t.Setenv("SBOM_GENERATION_ENABLED", "")
	t.Setenv("SBOM_TIMEOUT", "120")
	c = GeneratorConfigFromEnv("")
	if !c.Enabled || c.Timeout != 2*time.Minute {
		t.Fatalf("defaults = %+v", c)
	}
}
