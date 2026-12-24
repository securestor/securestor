package scanner

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestGrypeDB(run func(ctx context.Context, bin string, args ...string) (string, error)) *grypeDBState {
	return &grypeDBState{run: run, updateLimit: time.Minute}
}

func TestGrypeDBConcurrentScansShareOneDownload(t *testing.T) {
	var updates int32
	release := make(chan struct{})
	g := newTestGrypeDB(func(ctx context.Context, bin string, args ...string) (string, error) {
		if args[1] == "update" {
			atomic.AddInt32(&updates, 1)
			<-release
		}
		return "", nil
	})
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := g.ensure(context.Background(), "grype")
			errs <- err
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("ensure: %v", err)
		}
	}
	if n := atomic.LoadInt32(&updates); n != 1 {
		t.Fatalf("db update ran %d times, want 1", n)
	}
}

func TestGrypeDBScanDeadlineDoesNotCancelDownload(t *testing.T) {
	release := make(chan struct{})
	var cancelled atomic.Bool
	g := newTestGrypeDB(func(ctx context.Context, bin string, args ...string) (string, error) {
		if args[1] == "update" {
			select {
			case <-release:
			case <-ctx.Done():
				cancelled.Store(true)
				return "", ctx.Err()
			}
		}
		return "", nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := g.ensure(ctx, "grype")
	if err == nil || !strings.Contains(err.Error(), "still downloading") {
		t.Fatalf("want a still-downloading error, got %v", err)
	}
	close(release)
	if _, err := g.ensure(context.Background(), "grype"); err != nil {
		t.Fatalf("after the download: %v", err)
	}
	if cancelled.Load() {
		t.Fatal("the scan's deadline cancelled the shared download")
	}
}

func TestGrypeDBFailureIsReportedAndRetried(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	g := newTestGrypeDB(func(ctx context.Context, bin string, args ...string) (string, error) {
		if fail.Load() {
			return "", errors.New("network unreachable")
		}
		return "", nil
	})
	if _, err := g.ensure(context.Background(), "grype"); err == nil || !strings.Contains(err.Error(), "network unreachable") {
		t.Fatalf("want the download error, got %v", err)
	}
	// Within the retry window the error is returned without another attempt.
	if _, err := g.ensure(context.Background(), "grype"); err == nil {
		t.Fatal("want the cached error")
	}
	fail.Store(false)
	g.mu.Lock()
	g.lastCheck = time.Now().Add(-grypeDBRetryAfter - time.Second)
	g.mu.Unlock()
	env, err := g.ensure(context.Background(), "grype")
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	found := false
	for _, e := range env {
		found = found || e == "GRYPE_DB_AUTO_UPDATE=false"
	}
	if !found {
		t.Fatal("scans must run grype with auto-update off")
	}
}

func TestParseGrypeDBBuilt(t *testing.T) {
	cases := map[string]string{
		"Path:      /db/6\nSchema:    v6.0.2\nBuilt:     2025-03-12T04:24:56Z\nStatus:    valid": "2025-03-12T04:24:56Z",
		"Location:  /db/5\nBuilt:     2024-01-01 01:31:45 +0000 UTC\nStatus:    valid":           "2024-01-01T01:31:45Z",
	}
	for in, want := range cases {
		got, ok := parseGrypeDBBuilt(in)
		if !ok || got.Format(time.RFC3339) != want {
			t.Errorf("parse %q: got %v %v, want %s", in, got, ok, want)
		}
	}
	if _, ok := parseGrypeDBBuilt("Status: valid"); ok {
		t.Error("no Built line should not parse")
	}
}

func TestGrypeDBLockSerializesUpdaters(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockGrypeDBDir(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := lockGrypeDBDir(ctx, dir); err == nil {
		t.Fatal("a second updater must wait while the first holds the lock")
	}
	unlock()
	again, err := lockGrypeDBDir(context.Background(), dir)
	if err != nil {
		t.Fatalf("the lock should be free after unlock: %v", err)
	}
	again()
	if u, err := lockGrypeDBDir(context.Background(), ""); err != nil {
		t.Fatal(err)
	} else {
		u()
	}
}
