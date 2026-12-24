//go:build linux && (amd64 || arm64)

package sandbox

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test program is its own helper, and also plays a hostile tool.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == Command {
		fmt.Fprintln(os.Stderr, Main(os.Args[2:]))
		os.Exit(126)
	}
	if len(os.Args) > 2 && os.Args[1] == "hostile-dial" {
		_, err := net.DialTimeout(os.Args[2], os.Args[3], 3*time.Second)
		fmt.Println(err)
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sandboxed(t *testing.T, p Policy, argv ...string) (string, error) {
	t.Helper()
	if err := Supported(); err != nil {
		t.Skip(err)
	}
	self, _ := os.Executable()
	p.Read = append(p.Read, self)
	args, err := Wrap(p, argv)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(self, args...).CombinedOutput()
	return string(out), err
}

func TestFilesOutsideThePolicyAreOutOfReach(t *testing.T) {
	secretDir, scratch := t.TempDir(), t.TempDir()
	secret := filepath.Join(secretDir, "token")
	if err := os.WriteFile(secret, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(scratch, "link")); err != nil {
		t.Fatal(err)
	}
	p := Policy{Files: true, Read: SystemPaths(), Write: []string{scratch}}

	if out, err := sandboxed(t, p, "/bin/sh", "-c", "echo hi > "+scratch+"/f && cat "+scratch+"/f"); err != nil || strings.TrimSpace(out) != "hi" {
		t.Fatalf("work in the scratch folder: %q, %v", out, err)
	}
	for name, script := range map[string]string{
		"read":          "cat " + secret,
		"list":          "ls " + secretDir,
		"follow a link": "cat " + scratch + "/link",
		"write":         "echo x > " + secretDir + "/new",
		"delete":        "rm -f " + secret + " && test ! -e " + secret,
		"copy by shell": "cd " + scratch + " && ln " + secret + " hard && cat hard",
		"environment":   fmt.Sprintf("cat /proc/%d/environ", os.Getpid()),
		"signal":        fmt.Sprintf("kill -0 %d", os.Getpid()),
	} {
		if name == "signal" {
			if abi, _ := landlockABI(); abi < 6 {
				continue
			}
		}
		if out, err := sandboxed(t, p, "/bin/sh", "-c", script); err == nil || strings.Contains(out, "s3cret") {
			t.Errorf("%s was allowed: %q", name, out)
		}
	}
	p.List = []string{"/"}
	if out, err := sandboxed(t, p, "/bin/ls", secretDir); err != nil || !strings.Contains(out, "token") {
		t.Errorf("list names: %q, %v", out, err)
	}
	if out, err := sandboxed(t, p, "/bin/cat", secret); err == nil {
		t.Errorf("listing names also allowed reading: %q", out)
	}
	if data, err := os.ReadFile(secret); err != nil || string(data) != "s3cret" {
		t.Fatalf("the secret changed: %q, %v", data, err)
	}
}

func TestNoNetwork(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	self, _ := os.Executable()
	if out, err := sandboxed(t, Policy{}, self, "hostile-dial", "tcp", l.Addr().String()); err != nil {
		t.Fatalf("network without the restriction: %s, %v", out, err)
	}
	for _, network := range []string{"tcp", "udp"} {
		if out, err := sandboxed(t, Policy{NoNetwork: true}, self, "hostile-dial", network, l.Addr().String()); err == nil {
			t.Errorf("%s was allowed: %s", network, out)
		}
	}
}

func TestRestrictionsCannotBeLifted(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	secret := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(secret, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	outer := Policy{Files: true, Read: SystemPaths(), NoNetwork: true}
	again, _ := Wrap(Policy{Files: true, Read: []string{"/"}}, []string{"/bin/cat", secret})
	if out, err := sandboxed(t, outer, append([]string{self}, again...)...); err == nil || strings.Contains(out, "s3cret") {
		t.Errorf("a nested, wider policy read the file: %q", out)
	}
	again, _ = Wrap(Policy{}, []string{self, "hostile-dial", "tcp", l.Addr().String()})
	if out, err := sandboxed(t, outer, append([]string{self}, again...)...); err == nil {
		t.Errorf("a nested, wider policy opened a connection: %q", out)
	}
	if out, err := sandboxed(t, Policy{}, "/usr/bin/unshare", "-U", "true"); err == nil {
		t.Errorf("a new namespace was allowed: %q", out)
	}
}

func TestFileSizeLimit(t *testing.T) {
	dir := t.TempDir()
	if out, err := sandboxed(t, Policy{MaxFileBytes: 1 << 20}, "/bin/sh", "-c", "head -c 3000000 /dev/zero > "+dir+"/big"); err == nil {
		t.Errorf("a file over the limit was written: %q", out)
	}
	if st, err := os.Stat(filepath.Join(dir, "big")); err == nil && st.Size() > 1<<20 {
		t.Errorf("the file has %d bytes", st.Size())
	}
}

func TestBadPolicyStartsNothing(t *testing.T) {
	self, _ := os.Executable()
	out, err := exec.Command(self, Command, "{", "--", "/bin/echo", "started").CombinedOutput()
	if err == nil || strings.Contains(string(out), "started") {
		t.Fatalf("%q, %v", out, err)
	}
}
