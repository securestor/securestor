package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// clamscan loads ClamAV's whole signature database for every scan: about 40
// seconds of CPU time and 1 GB of memory, however small the file. This server
// therefore keeps one clamd running, which loads it once. While clamd is not
// ready, and whenever it cannot scan a file, clamscan does the work, so a
// problem with clamd makes scans slower but never leaves one out.

const (
	clamdMinMemory      = 3 << 30 // less than this: clamscan, unless CLAMAV_USE_CLAMD=true
	clamdReloadMemory   = 6 << 30 // enough to hold two databases while signatures update
	clamdSettleTime     = 2 * time.Minute
	clamdSelfCheck      = 5 * time.Minute // how often clamd looks for new signatures
	clamdRestartMin     = 5 * time.Second
	clamdRestartMax     = 5 * time.Minute
	clamdPingTimeout    = 2 * time.Second
	defaultClamDatabase = "/var/lib/clamav"
)

type clamdServer struct {
	dbDir, dir, socket, conf string
	concurrentReload         bool
	poll                     time.Duration // how often to look for signatures
	restart                  time.Duration // first pause before a restart
	private                  bool          // see StartPrivateClamd

	mu     sync.Mutex
	detail string   // why it is not ready
	door   *os.File // the way to a private clamd, while it runs
}

var (
	clamd    atomic.Pointer[clamdServer]
	clamdOff atomic.Pointer[string] // why clamd is not used
)

// StartClamd starts clamd in the background and keeps it running until stop is
// called. It does nothing where clamd is not installed, is turned off with
// CLAMAV_USE_CLAMD=false, or would take too much of the memory.
func StartClamd() (stop func()) { return startClamd("") }

func startClamd(privateIn string) (stop func()) {
	memory := availableMemory()
	if reason := clamdDisabled(memory); reason != "" {
		clamdOff.Store(&reason)
		slog.Info("ClamAV loads its signatures for every scan", "component", "clamd", "reason", reason)
		return func() {}
	}
	s, err := newClamdServer(clamDatabaseDir(), privateIn, memory == 0 || memory >= clamdReloadMemory)
	if err != nil {
		reason := "clamd could not be set up"
		clamdOff.Store(&reason)
		slog.Warn("ClamAV loads its signatures for every scan", "component", "clamd", "error", err)
		return func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	clamd.Store(s)
	go func() {
		defer close(done)
		s.run(ctx)
	}()
	return func() {
		clamd.CompareAndSwap(s, nil)
		cancel()
		<-done
		os.RemoveAll(s.dir)
	}
}

func clamDatabaseDir() string {
	if dir := strings.TrimSpace(os.Getenv("CLAMAV_DATABASE_PATH")); dir != "" {
		return dir
	}
	return defaultClamDatabase
}

// clamdDisabled says why clamd should not run, or "".
func clamdDisabled(memory uint64) string {
	if remote != nil {
		return "scanners run in the scan workers"
	}
	forced := false
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("CLAMAV_USE_CLAMD"))); v {
	case "", "auto":
	case "true", "1", "yes", "on":
		forced = true
	case "false", "0", "no", "off":
		return "turned off"
	default:
		slog.Warn("CLAMAV_USE_CLAMD is not true, false or auto; using auto", "component", "clamd")
	}
	for _, bin := range []string{"clamd", "clamdscan"} {
		if _, err := exec.LookPath(bin); err != nil {
			return bin + " is not installed"
		}
	}
	if !forced && memory > 0 && memory < clamdMinMemory {
		return "this server has less than 3 GB of memory"
	}
	return ""
}

// availableMemory is the memory limit of the container, or the memory of the
// machine if that is lower. 0 means unknown.
func availableMemory() uint64 {
	var lowest uint64
	add := func(n uint64, err error) {
		if err == nil && n > 0 && (lowest == 0 || n < lowest) {
			lowest = n
		}
	}
	for _, file := range []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"} {
		if data, err := os.ReadFile(file); err == nil {
			add(strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)) // "max": no limit
		}
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		if f := strings.Fields(string(data)); len(f) > 1 && f[0] == "MemTotal:" {
			n, err := strconv.ParseUint(f[1], 10, 64)
			add(n*1024, err)
		}
	}
	return lowest
}

func newClamdServer(dbDir, privateIn string, concurrentReload bool) (*clamdServer, error) {
	// The socket's full path may have at most 107 characters, so not TMPDIR
	parent := "/tmp"
	if privateIn != "" {
		parent = privateIn
	}
	dir, err := os.MkdirTemp(parent, "securestor-clamd-*")
	if err != nil {
		if dir, err = os.MkdirTemp("", "clamd-*"); err != nil {
			return nil, err
		}
	}
	s := &clamdServer{dbDir: dbDir, dir: dir, private: privateIn != "", socket: filepath.Join(dir, "s"), conf: filepath.Join(dir, "clamd.conf"),
		concurrentReload: concurrentReload, poll: 10 * time.Second, restart: clamdRestartMin, detail: "starting"}
	if err := os.WriteFile(s.conf, []byte(s.config()), 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	return s, nil
}

// config leaves the scan limits at their defaults, which are clamscan's too.
func (s *clamdServer) config() string {
	temp := os.TempDir()
	if s.private {
		temp = s.dir // the only folder it can write
	}
	reload := "no" // scans wait while new signatures load
	if s.concurrentReload {
		reload = "yes" // scans go on, with both databases in memory
	}
	return fmt.Sprintf(`DatabaseDirectory %s
LocalSocket %s
LocalSocketMode 600
FixStaleSocket yes
Foreground yes
TemporaryDirectory %s
SelfCheck %d
ConcurrentDatabaseReload %s
AlertExceedsMax no
`, s.dbDir, s.socket, temp, int(clamdSelfCheck.Seconds()), reload)
}

func (s *clamdServer) run(ctx context.Context) {
	pause := s.restart
	for ctx.Err() == nil {
		for !signaturesReady(s.dbDir, time.Now()) {
			s.setDetail("waiting for ClamAV's signatures")
			if !sleepFor(ctx, s.poll) {
				return
			}
		}
		s.setDetail("loading signatures")
		started := time.Now()
		reason := s.serve(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > clamdRestartMax {
			pause = s.restart // it had been running well
		}
		s.setDetail("stopped, starting again")
		slog.Warn("clamd stopped; ClamAV loads its signatures for every scan until it is back",
			"component", "clamd", "error", reason, "restart_in", pause.String())
		if !sleepFor(ctx, pause) {
			return
		}
		if pause *= 2; pause > clamdRestartMax {
			pause = clamdRestartMax
		}
	}
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// signaturesReady reports whether clamd can load dir. The first download
// fetches several files: wait for the two large ones, or, with a database of
// the customer's own, until nothing has changed for a while.
func signaturesReady(dir string, now time.Time) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	have, any, newest := map[string]bool{}, false, time.Time{}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		switch ext {
		case ".cvd", ".cld", ".cud", ".hdb", ".hsb", ".mdb", ".msb", ".ndb", ".ldb", ".db", ".yar", ".yara":
			any = true
			have[strings.TrimSuffix(entry.Name(), ext)] = true
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	return have["main"] && have["daily"] || any && now.Sub(newest) > clamdSettleTime
}

// serve runs clamd until it ends, and returns why it did.
func (s *clamdServer) serve(ctx context.Context) error {
	cmd := toolenv.Command(ctx, "clamd", "--config-file="+s.conf)
	log := &clamdLog{}
	cmd.Stdout, cmd.Stderr = log, log
	if s.private {
		ended := make(chan struct{})
		hidden := make(chan struct{})
		go func() { defer close(hidden); s.hideSocket(ended) }()
		defer func() { close(ended); <-hidden; s.setDoor(nil) }()
	}
	err := runWithParent(cmd)
	if last := log.lastError(); last != "" {
		return errors.New(last)
	}
	if err == nil {
		return errors.New("it ended by itself")
	}
	return err
}

// ready reports whether clamd answers. It does once its signatures are loaded.
func (s *clamdServer) ready(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, clamdPingTimeout)
	defer cancel()
	address := s.socket
	if s.private {
		door := s.openDoor()
		if door == nil {
			return false
		}
		defer door.Close()
		address = doorPath(door)
	}
	answer, err := askClamd(ctx, address, "PING", nil)
	return err == nil && answer == "PONG"
}

func (s *clamdServer) setDetail(detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.detail = detail
}

// MalwareEngineStatus describes for administrators how ClamAV runs here.
func MalwareEngineStatus(ctx context.Context) string {
	if remote != nil {
		if status := remote.Status(); status != nil && status.MalwareEngine != "" {
			return status.MalwareEngine
		}
		return "ClamAV"
	}
	if s := clamd.Load(); s != nil {
		if s.ready(ctx) {
			return "ClamAV, signatures kept in memory"
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return "ClamAV, slow scans: clamd is " + s.detail
	}
	if reason := clamdOff.Load(); reason != nil {
		return "ClamAV, loads its signatures for every scan (clamd: " + *reason + ")"
	}
	return "ClamAV (clamscan)"
}

// countFiles is what clamscan would report as scanned; clamdscan does not say.
func countFiles(path string) int {
	n := 0
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Size() > 0 {
			n++
		}
		return nil
	})
	return n
}

// clamdLog passes on what matters from clamd's output.
type clamdLog struct {
	mu   sync.Mutex
	rest []byte
	err  string
}

func (l *clamdLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rest = append(l.rest, p...)
	for {
		i := bytes.IndexByte(l.rest, '\n')
		if i < 0 {
			break
		}
		l.line(strings.TrimSpace(string(l.rest[:i])))
		l.rest = l.rest[i+1:]
	}
	if len(l.rest) > 4096 {
		l.rest = nil
	}
	return len(p), nil
}

func (l *clamdLog) line(line string) {
	switch {
	case strings.Contains(line, "ERROR:"):
		_, text, _ := strings.Cut(line, "ERROR:")
		l.err = strings.TrimSpace(text)
	case strings.Contains(line, "Database correctly reloaded"):
		slog.Info("clamd loaded new signatures", "component", "clamd")
	}
}

func (l *clamdLog) lastError() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}
