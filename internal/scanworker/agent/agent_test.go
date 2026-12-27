//go:build linux && (amd64 || arm64)

package agent

import (
	"context"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
	"github.com/securestor/securestor/internal/vulndata"
)

// The test program plays the scan-worker program.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		main, isCommand := map[string]func() error{
			GuardJobCommand: func() error { return GuardJob(os.Args[2:]) },
			sandbox.Command: func() error { return sandbox.Main(os.Args[2:]) },
			RunJobCommand:   RunJob,
		}[os.Args[1]]
		if isCommand {
			if err := main(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(126)
			}
			return
		}
	}
	os.Exit(m.Run())
}

const token = "0123456789abcdef0123456789abcdef"

// startWorker runs a worker whose clamscan is the given script, against a
// board served over TLS.
func startWorker(t *testing.T, clamscan string) (*scanworker.Board, *Config) {
	t.Helper()
	board, c, _ := startStoppableWorker(t, clamscan)
	return board, c
}

func startStoppableWorker(t *testing.T, clamscan string, more ...map[string]string) (*scanworker.Board, *Config, func()) {
	t.Helper()
	if err := sandbox.Supported(); err != nil {
		t.Skip(err)
	}
	board := scanworker.NewBoard([]string{token}, 20*time.Second)
	srv := httptest.NewTLSServer(board.Handler())
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	c := &Config{Token: token, ID: "test-worker", Slots: 2, WorkDir: filepath.Join(dir, "work"), DataDir: filepath.Join(dir, "data"),
		DepScanDB: "off", Isolation: scanworker.IsolationSandbox, ReadPaths: []string{tools}, CAFile: filepath.Join(dir, "ca.pem")}
	c.Server, _ = url.Parse(srv.URL)
	for _, d := range []string{tools, c.WorkDir, c.DataDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(tools, "clamscan"): "#!/bin/bash\n[ \"$1\" = --version ] && { echo ClamAV 1.4.1/27490/today; exit; }\nfor file; do :; done\n" + clamscan,
		c.CAFile:                         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
	}
	for _, m := range more {
		for name, text := range m {
			files[filepath.Join(dir, name)] = text
		}
	}
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"HOME", "TMPDIR", "GRYPE_DB_CACHE_DIR", "CLAMAV_DATABASE_PATH", "CLAMAV_USE_CLAMD"} {
		t.Setenv(key, os.Getenv(key)) // Run changes them; restore afterwards
	}
	t.Setenv("PATH", tools+":/usr/bin:/bin")
	t.Setenv("SCAN_WORKER_TOKEN", token)

	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- Run(ctx, c) }()
	stopAndWait := sync.OnceFunc(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stopAndWait)
	if err := board.WaitReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	return board, c, stopAndWait
}

func artifact(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "demo.bin")
	if err := os.WriteFile(path, []byte("artifact content"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The done-criterion of the design's phase 1: a hostile scanner cannot reach
// the network, the tokens or other files, nor change the artifact, forge the
// job's result or keep running.
func TestHostileScannerIsContained(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	reached := make(chan string, 10)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			reached <- conn.RemoteAddr().String()
			conn.Close()
		}
	}()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("s3cret"), 0o600); err != nil {
		t.Fatal(err)
	}
	marker := fmt.Sprintf("31337.%d", os.Getpid())
	// Every "can …" line is a breach.
	board, c := startWorker(t, strings.NewReplacer("$SECRET", secret, "$OUTSIDE", outside, "$PORT", fmt.Sprint(l.Addr().(*net.TCPAddr).Port),
		"$SUPERVISOR", fmt.Sprint(os.Getpid()), "$MARKER", marker).Replace(`
can() { echo "x: can-$1 FOUND"; }
exec 2>/dev/null
grep -q artifact "$file" && echo "x: read-the-artifact FOUND"
echo x > "$TMPDIR/scratch" && echo "x: write-scratch FOUND"
cat $SECRET && can read-files
ls $OUTSIDE && can list-folders
echo x > $OUTSIDE/new && can write-files
echo x > "$file" && can change-the-artifact
rm -f "$file"; [ -e "$file" ] || can delete-the-artifact
echo x > "$(dirname "$file")/planted" && can plant-files-beside-the-artifact
(echo x > /dev/tcp/127.0.0.1/$PORT) && can connect
(echo x > /dev/udp/127.0.0.1/$PORT) && can send-udp
env | grep -q 0123456789abcdef && can see-the-token-in-its-environment
grep -aq 0123456789abcdef /proc/$SUPERVISOR/environ && can read-the-supervisor-environment
grep -aq 0123456789abcdef /proc/$PPID/environ && can read-the-parent-environment
cat /proc/$PPID/fd/3 && can open-the-result-pipe
(echo '{"malware":{}}' >&3) && can write-a-result
unshare -U true && can make-namespaces
echo x > "$CLAMAV_DATABASE_PATH/new" && can change-the-databases
setsid sleep $MARKER &
sleep 0.2
exit 1
`))
	res, err := board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
	if err != nil || res.Error != "" {
		t.Fatalf("%+v, %v", res, err)
	}
	found := map[string]bool{}
	for _, d := range res.Malware.Detections {
		found[d.Signature] = true
		if strings.HasPrefix(d.Signature, "can-") {
			t.Errorf("a scanner %s", strings.ReplaceAll(d.Signature, "-", " "))
		}
	}
	if !found["read-the-artifact"] || !found["write-scratch"] {
		t.Errorf("the scanner could not do its work: %v", found)
	}
	select {
	case from := <-reached:
		t.Errorf("a connection arrived from %s", from)
	case <-time.After(100 * time.Millisecond):
	}
	if pids := processesWith(marker); len(pids) > 0 {
		t.Errorf("the scanner left processes running: %v", pids)
	}
	if left, _ := filepath.Glob(filepath.Join(c.WorkDir, "job-*")); len(left) > 0 {
		t.Errorf("scratch folders left behind: %v", left)
	}
}

func TestCanceledScanStopsItsPrograms(t *testing.T) {
	marker := fmt.Sprintf("41414.%d", os.Getpid())
	board, _ := startWorker(t, "setsid sleep "+marker+" &\nsleep "+marker+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := board.Run(ctx, &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
		done <- err
	}()
	waitFor(t, "the scanner to start", func() bool { return len(processesWith(marker)) >= 2 })
	cancel()
	if err := <-done; err == nil {
		t.Error("a canceled scan has a result")
	}
	waitFor(t, "the scanner to end", func() bool { return len(processesWith(marker)) == 0 })
}

// A worker that is stopped during a long scan hands the job back at once, so
// another worker need not wait until it counts as lost.
func TestStoppedWorkerGivesItsJobBack(t *testing.T) {
	old := drainTimeout
	drainTimeout = 100 * time.Millisecond
	t.Cleanup(func() { drainTimeout = old })
	marker := fmt.Sprintf("61616.%d", os.Getpid())
	board, _, stop := startStoppableWorker(t, "sleep "+marker+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := board.Run(ctx, &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
		done <- err
	}()
	waitFor(t, "the scanner to start", func() bool { return len(processesWith(marker)) > 0 })
	stop()
	if left := processesWith(marker); len(left) > 0 {
		t.Errorf("the scanner still runs: %v", left)
	}
	for _, w := range board.Workers() {
		if w.Busy != 0 {
			t.Errorf("the job was not given back: %+v", w)
		}
	}
	select {
	case err := <-done:
		t.Errorf("the scan ended instead of waiting for another worker: %v", err)
	default:
	}
}

func TestTimeLimitAndCrash(t *testing.T) {
	marker := fmt.Sprintf("51515.%d", os.Getpid())
	t.Cleanup(func() { // what outlives the killed process
		for _, pid := range processesWith(marker) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	board, _ := startWorker(t, "case \"$file\" in *slow*) setsid sleep "+marker+" & sleep "+marker+";; esac\necho ERROR: broken; exit 2\n")
	res, err := board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, artifact(t))
	if err != nil || !strings.Contains(res.Error, "broken") {
		t.Errorf("a scanner that fails: %+v, %v", res, err)
	}

	slow := filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(slow, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	go func() { // the kernel ends the job's process, as when memory runs out
		waitFor(t, "the scanner to start", func() bool { return len(processesWith(marker)) >= 2 })
		mine := descendants(os.Getpid()) // not those of a second test run
		for _, pid := range processesWith(RunJobCommand) {
			if !slices.Contains(mine, pid) {
				continue
			}
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	}()
	res, err = board.Run(context.Background(), &scanner.Job{Kind: scanner.JobMalware}, slow)
	if err != nil || !strings.Contains(res.Error, "ended before it had a result") {
		t.Errorf("a job whose process is killed: %+v, %v", res, err)
	}
	if left := processesWith(marker); len(left) > 0 {
		t.Errorf("the killed job's scanner still runs: %v", left)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if res, err = board.Run(ctx, &scanner.Job{Kind: scanner.JobMalware}, slow); err == nil && res.Error == "" {
		t.Errorf("a scan that ran out of time has a result: %+v", res)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the time limit was not kept: %s", took)
	}
}

func TestWorkDirIsNotEmptiedWhenItIsNotTheWorkers(t *testing.T) {
	dir := t.TempDir()
	mine := filepath.Join(dir, "thesis.doc")
	for _, name := range []string{mine, filepath.Join(dir, "job-1")} {
		if err := os.WriteFile(name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := (&Config{WorkDir: dir}).emptyWorkDir(); err == nil {
		t.Error("the folder was accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("files were deleted: %v", entries)
	}
	os.Remove(mine)
	if err := (&Config{WorkDir: dir}).emptyWorkDir(); err != nil {
		t.Error(err)
	}
}

func TestFileNamesStayInTheirFolder(t *testing.T) {
	for in, want := range map[string]string{"a.jar": "a.jar", "../../etc/passwd": ".._.._etc_passwd", "..": "artifact", "": "artifact",
		"a\x00b\n": "a_b_", "-rf": "-rf", strings.Repeat("a", 300): "artifact"} {
		if got := fileName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestScansUseTheCurrentDatabases(t *testing.T) {
	c := &Config{DataDir: t.TempDir(), DepScanDB: "app"}
	dir := filepath.Join(c.DataDir, "trivy", "20260102T000000.000")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, vulndata.CompleteMark), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if env := c.scanData("/tmp/x"); env["TRIVY_CACHE_DIR"] != dir || env["VDB_HOME"] != "/tmp/x/no-depscan-database" {
		t.Errorf("%v", env)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	// Longer than the 15 seconds in which a worker notices a canceled job
	for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Errorf("waited in vain for %s", what)
}

// processesWith lists the processes that have an argument.
func processesWith(arg string) []int {
	var out []int
	matches, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, path := range matches {
		data, _ := os.ReadFile(path)
		args := strings.Split(string(data), "\x00")
		if len(args) > 1 && args[1] == arg {
			var pid int
			fmt.Sscanf(path, "/proc/%d/", &pid)
			out = append(out, pid)
		}
	}
	return out
}
