//go:build linux && (amd64 || arm64)

package agent

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
)

// fakeClamd answers like clamd. Its scan function, which gets the received
// file as fd, is up to the test.
const fakeClamd = `#!/usr/bin/env python3
import array, os, socket, sys
conf = dict(l.split(" ", 1) for l in open(sys.argv[1].split("=", 1)[1]).read().splitlines())
def scan(fd):
    $SCAN
os.umask(0o177)
l = socket.socket(socket.AF_UNIX); l.bind(conf["LocalSocket"]); l.listen()
while True:
    c, _ = l.accept()
    command = c.recv(1)
    while command[-1:] not in (b"", b"\0"): command += c.recv(1)
    if command == b"zPING\0": c.sendall(b"PONG\0")
    if command == b"zVERSION\0": c.sendall(b"ClamAV 1.4.3/28219/Tue Dec 22 06:27:30 2026\0")
    if command == b"zFILDES\0":
        _, control, _, _ = c.recvmsg(1, socket.CMSG_SPACE(4))
        fd = array.array("i", control[0][2])[0]
        c.sendall(b"fd[%d]: %s\0" % (fd, scan(fd).encode()))
        os.close(fd)
    c.close()
`

func startWorkerWithClamd(t *testing.T, clamscan, scan string) (*scanworker.Board, *Config) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip(err)
	}
	t.Setenv("CLAMAV_USE_CLAMD", "true")
	board, c, _ := startStoppableWorker(t, clamscan, map[string]string{
		"tools/clamd":           strings.Replace(fakeClamd, "$SCAN", strings.ReplaceAll(strings.TrimSpace(scan), "\n", "\n    "), 1),
		"tools/clamdscan":       "#!/bin/sh\nexit 2\n",
		"data/clamav/main.cvd":  "",
		"data/clamav/daily.cvd": "",
	})
	waitForClamd(t)
	return board, c
}

func waitForClamd(t *testing.T) {
	t.Helper()
	waitFor(t, "clamd", func() bool {
		door := scanner.PrivateClamd(context.Background())
		if door != nil {
			door.Close()
		}
		return door != nil
	})
}

// clamd reads the artifacts of many scans, so it gets no more access than a
// scanner: nothing but the opened file, and that only to read.
func TestHostileClamdIsContained(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Every "can-…" is a breach.
	board, _ := startWorkerWithClamd(t, "echo ERROR: clamscan was used; exit 2\n", strings.NewReplacer("$SECRET", secret, "$OUTSIDE", outside,
		"$PORT", fmt.Sprint(l.Addr().(*net.TCPAddr).Port), "$SUPERVISOR", fmt.Sprint(os.Getpid())).Replace(`
done = []
def can(name, f):
    try: f()
    except OSError: return
    done.append("can-" + name)
path = os.readlink("/proc/self/fd/%d" % fd)
if b"artifact" in os.pread(fd, 100, 0): done.append("read-the-artifact")
can("read-files", lambda: open("$SECRET").read())
can("write-files", lambda: open("$OUTSIDE/new", "w"))
can("change-the-artifact", lambda: os.write(fd, b"x"))
can("reopen-the-artifact", lambda: open("/proc/self/fd/%d" % fd, "r+"))
can("open-the-artifact-by-name", lambda: open(path))
can("list-the-jobs", lambda: os.listdir(os.path.dirname(path) + "/../../.."))
can("change-the-signatures", lambda: open(conf["DatabaseDirectory"] + "/new", "w"))
can("connect", lambda: socket.create_connection(("127.0.0.1", $PORT), 1))
can("read-the-supervisor-environment", lambda: open("/proc/$SUPERVISOR/environ", "rb").read())
if any("0123456789abcdef" in v for v in os.environ.values()): done.append("can-see-the-token")
open(conf["TemporaryDirectory"] + "/scratch", "w")
return "+".join(done) + " FOUND"
`))
	res, err := board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
	if err != nil || res.Error != "" {
		t.Fatalf("%+v, %v", res, err)
	}
	m := res.Malware
	if len(m.Detections) != 1 || m.Detections[0].Signature != "read-the-artifact" || m.Detections[0].File != "demo.bin" {
		t.Errorf("%+v", m.Detections)
	}
	if m.Engine != "clamd" || m.EngineVersion != "1.4.3" || m.SignatureVersion != "28219" || m.ScannedFiles != 1 || m.InfectedFiles != 1 {
		t.Errorf("%+v", m)
	}
}

// Scanners run as the same user as clamd but must not be able to talk to it:
// they could stop it or attack it. Here clamd fails, so that clamscan, which
// plays the hostile scanner, is used.
func TestScannersCannotReachClamd(t *testing.T) {
	board, c := startWorkerWithClamd(t, `
python3 - <<'E'
import glob, re, socket
def can(name, address):
    s = socket.socket(socket.AF_UNIX)
    try: s.connect(address)
    except OSError: return
    print("x: can-" + name + " FOUND")
known = re.findall(r"\S*securestor-clamd\S*/s\b", open("/proc/net/unix").read())
print("x: %s FOUND" % ("knows-the-name" if known else "blind"))
for a in known: can("connect-by-name", a)
for a in glob.glob("/proc/[0-9]*/fd/*"): can("connect-by-handle", a)
for n in range(64): can("connect-by-inherited-handle", "/proc/self/fd/%d" % n)
E
exit 1
`, `return "Can't scan ERROR"`)
	res, err := board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
	if err != nil || res.Error != "" {
		t.Fatalf("%+v, %v", res, err)
	}
	if res.Malware.Engine != "clamscan" {
		t.Errorf("scanned with %s", res.Malware.Engine)
	}
	if d := res.Malware.Detections; len(d) != 1 || d[0].Signature != "knows-the-name" {
		t.Errorf("%+v", d)
	}
	if left, _ := filepath.Glob(filepath.Join(c.WorkDir, "supervisor", "securestor-clamd-*", "s")); len(left) > 0 {
		t.Errorf("the socket still has a name: %v", left)
	}
}

// clamscan does the scan during which clamd ends, and clamd comes back.
func TestClamdEndsDuringAScan(t *testing.T) {
	board, _ := startWorkerWithClamd(t, "exit 0\n", `os._exit(1)`)
	res, err := board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
	if err != nil || res.Error != "" || res.Malware.Engine != "clamscan" {
		t.Fatalf("%+v, %v", res, err)
	}
	waitForClamd(t)
}
