package toolenv

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func setSecrets(t *testing.T) {
	t.Helper()
	for _, k := range []string{"DATABASE_URL", "DATABASE_MIGRATION_URL", "JWT_SECRET", "REDIS_URL", "SECURESTOR_MASTER_KEY",
		"AWS_SECRET_ACCESS_KEY", "SMTP_PASSWORD", "BOOTSTRAP_ADMIN_PASSWORD", "COSIGN_PASSWORD", "SOME_FUTURE_SETTING"} {
		t.Setenv(k, "leaked-"+k)
	}
}

func TestProgramsGetNoServerSecrets(t *testing.T) {
	setSecrets(t)
	t.Setenv("HTTPS_PROXY", "http://proxy:3128")
	out, err := Command(context.Background(), "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "leaked-") {
		t.Fatalf("a program received secrets:\n%s", out)
	}
	for _, want := range []string{"PATH=", "HTTPS_PROXY=http://proxy:3128"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("%s is missing from\n%s", want, out)
		}
	}
	for program := range own {
		if env := strings.Join(For(program), "\n"); strings.Contains(env, "leaked-") {
			t.Errorf("%s would receive secrets:\n%s", program, env)
		}
	}
}

func TestOwnSettingsReachOnlyTheirProgram(t *testing.T) {
	t.Setenv("TRIVY_PASSWORD", "mirror")
	t.Setenv("VDB_HOME", "/data/vdb")
	has := func(env []string, kv string) bool {
		return strings.Contains("\n"+strings.Join(env, "\n")+"\n", "\n"+kv+"\n")
	}
	if !has(Command(context.Background(), "/usr/local/bin/trivy", "fs").Env, "TRIVY_PASSWORD=mirror") {
		t.Error("trivy does not get its own setting")
	}
	if has(Command(context.Background(), "trufflehog").Env, "TRIVY_PASSWORD=mirror") {
		t.Error("trufflehog gets trivy's password")
	}
	if !has(Command(context.Background(), "python3", "-m", "depscan.cli").Env, "VDB_HOME=/data/vdb") {
		t.Error("dep-scan run as a Python module does not get its own setting")
	}
	if !has(For("grype", "GRYPE_DB_AUTO_UPDATE=false"), "GRYPE_DB_AUTO_UPDATE=false") {
		t.Error("extra variables are missing")
	}
}

// A program running as the same user must not get the environment from /proc.
func TestProtectProcess(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("needs Linux and an unprivileged user")
	}
	read := func() error {
		return Command(context.Background(), "cat", "/proc/"+strconv.Itoa(os.Getpid())+"/environ").Run()
	}
	if err := read(); err != nil {
		t.Skipf("already unreadable here: %v", err)
	}
	if err := ProtectProcess(); err != nil {
		t.Fatal(err)
	}
	if read() == nil {
		t.Fatal("a child process can still read this process's environment")
	}
	// The server itself still works: it can start programs and list its files.
	if out, err := Command(context.Background(), "echo", "ok").Output(); err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("starting a program: %q, %v", out, err)
	}
	if _, err := os.ReadDir("/proc/self/fd"); err != nil {
		t.Errorf("reading its own open files (used for metrics): %v", err)
	}
}

// Every program that reads artifacts must be started through this package.
func TestScannersUseThisPackage(t *testing.T) {
	direct := regexp.MustCompile(`exec\.Command(Context)?\(|cmd\.Env = .*os\.Environ\(\)`)
	for _, dir := range []string{"scanner", "embedded", "attestation"} {
		files, _ := filepath.Glob(filepath.Join("..", dir, "*.go"))
		if len(files) == 0 {
			t.Fatalf("no files in %s", dir)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if m := direct.FindString(string(src)); m != "" {
				t.Errorf("%s uses %q: start programs with toolenv.Command, so they do not inherit the server's secrets", f, m)
			}
		}
	}
}
