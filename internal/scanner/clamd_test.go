package scanner

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeClam puts scripts in PATH in place of ClamAV's programs.
func fakeClam(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir
}

// answering makes s a clamd that answers pings.
func answering(t *testing.T, s *clamdServer, answer string) {
	t.Helper()
	l, err := net.Listen("unix", s.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 6)
			_, _ = io.ReadFull(c, buf)
			if string(buf) == "zPING\x00" {
				_, _ = c.Write([]byte(answer))
			}
			c.Close()
		}
	}()
}

func testClamd(t *testing.T, dbDir string) *clamdServer {
	t.Helper()
	s, err := newClamdServer(dbDir, "", true)
	if err != nil {
		t.Fatal(err)
	}
	clamd.Store(s)
	t.Cleanup(func() {
		clamd.Store(nil)
		os.RemoveAll(s.dir)
	})
	return s
}

const (
	fakeVersion  = `case "$*" in *--version*) echo "ClamAV 1.4.3/28219/Tue Dec 22 06:27:30 2026"; exit 0;; esac` + "\n"
	fakeClamscan = fakeVersion + `echo "Scanned files: 1"; echo "Infected files: 0"`
)

func TestScanWithClamd(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.bin")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		answer, clamdscan, engine string
		detections                int
	}{
		"clean":     {"PONG\x00", `echo "Infected files: 0"`, "clamdscan", 0},
		"infected":  {"PONG\x00", `echo "` + file + `: Eicar FOUND"; exit 1`, "clamdscan", 1},
		"error":     {"PONG\x00", `echo "ERROR: Can't access file"; exit 2`, "clamscan", 0},
		"garbled":   {"PONG\x00", `exit 1`, "clamscan", 0},
		"not ready": {"", `echo "` + file + `: Eicar FOUND"; exit 1`, "clamscan", 0},
	} {
		t.Run(name, func(t *testing.T) {
			fakeClam(t, map[string]string{"clamscan": fakeClamscan, "clamdscan": fakeVersion + c.clamdscan})
			answering(t, testClamd(t, t.TempDir()), c.answer)
			r, err := NewMalwareEngineFromEnv().Scan(context.Background(), file)
			if err != nil {
				t.Fatal(err)
			}
			if r.Engine != c.engine || len(r.Detections) != c.detections || r.ScannedFiles != 1 || r.SignatureVersion != "28219" {
				t.Errorf("%+v", r)
			}
		})
	}
	t.Run("both fail", func(t *testing.T) {
		fakeClam(t, map[string]string{"clamscan": "exit 2", "clamdscan": "exit 2"})
		answering(t, testClamd(t, t.TempDir()), "PONG\x00")
		if r, err := NewMalwareEngineFromEnv().Scan(context.Background(), file); err == nil {
			t.Errorf("a failed scan gave a result: %+v", r)
		}
	})
}

func TestClamdRestarts(t *testing.T) {
	db := t.TempDir()
	dir := fakeClam(t, map[string]string{"clamd": `echo "$1" >> "$(dirname "$0")/starts"; echo "ERROR: out of memory"; exit 1`})
	s := testClamd(t, db)
	s.poll, s.restart = 5*time.Millisecond, 5*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.run(ctx); close(done) }()
	starts := func() int {
		data, _ := os.ReadFile(filepath.Join(dir, "starts"))
		return strings.Count(string(data), "--config-file="+s.conf)
	}
	time.Sleep(50 * time.Millisecond)
	if starts() != 0 {
		t.Error("started without signatures")
	}
	for _, name := range []string{"main.cvd", "daily.cld"} {
		if err := os.WriteFile(filepath.Join(db, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for end := time.Now().Add(5 * time.Second); starts() < 3 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if starts() < 3 {
		t.Errorf("started %d times", starts())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("does not stop")
	}
}

func TestSignaturesReady(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		files string
		age   time.Duration
		want  bool
	}{
		{"", 0, false},
		{"daily.cvd", 0, false}, // main.cvd is still downloading
		{"daily.cvd main.cvd", 0, true},
		{"own.ndb", 0, false},
		{"own.ndb", time.Hour, true},
		{"freshclam.dat", time.Hour, false},
	} {
		dir := t.TempDir()
		for _, name := range strings.Fields(c.files) {
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(filepath.Join(dir, name), now, now.Add(-c.age)); err != nil {
				t.Fatal(err)
			}
		}
		if got := signaturesReady(dir, now); got != c.want {
			t.Errorf("%q, %v old: %v", c.files, c.age, got)
		}
	}
	if signaturesReady("/does/not/exist", now) {
		t.Error("a missing folder is ready")
	}
}

func TestClamdDisabled(t *testing.T) {
	fakeClam(t, map[string]string{"clamd": "", "clamdscan": ""})
	for _, c := range []struct {
		setting string
		memory  uint64
		off     bool
	}{
		{"", 8 << 30, false}, {"", 0, false}, {"", 2 << 30, true}, {"true", 2 << 30, false}, {"false", 8 << 30, true}, {"nonsense", 8 << 30, false},
	} {
		t.Setenv("CLAMAV_USE_CLAMD", c.setting)
		if got := clamdDisabled(c.memory); (got != "") != c.off {
			t.Errorf("%q with %d bytes: %q", c.setting, c.memory, got)
		}
	}
	t.Setenv("PATH", t.TempDir())
	if got := clamdDisabled(0); got != "clamd is not installed" {
		t.Error(got)
	}
	if availableMemory() == 0 {
		t.Error("memory unknown")
	}
}
