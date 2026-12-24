package scanner

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// slowScanner records how many scanners run at once and waits for hold or
// for its context to end.
type slowScanner struct {
	stubScanner
	hold    time.Duration
	running *int32
	peak    *int32
}

func (s *slowScanner) Scan(ctx context.Context, path, artifactType string) (*ScanResult, error) {
	n := atomic.AddInt32(s.running, 1)
	defer atomic.AddInt32(s.running, -1)
	for {
		p := atomic.LoadInt32(s.peak)
		if n <= p || atomic.CompareAndSwapInt32(s.peak, p, n) {
			break
		}
	}
	select {
	case <-time.After(s.hold):
		return &ScanResult{ScannerName: s.name, ArtifactType: artifactType}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestExecutorHonoursConcurrency(t *testing.T) {
	var running, peak int32
	scanners := make([]Scanner, 6)
	for i := range scanners {
		scanners[i] = &slowScanner{stubScanner: stubScanner{name: fmt.Sprintf("s%d", i)}, hold: 30 * time.Millisecond, running: &running, peak: &peak}
	}
	request := &ScanRequest{ArtifactPath: "/tmp/x", ArtifactType: "docker", Timeout: 10 * time.Second, Concurrency: 2}
	results, err := NewParallelExecutor().Execute(context.Background(), request, scanners)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 6 {
		t.Fatalf("every scanner should report, got %d", len(results))
	}
	if peak != 2 {
		t.Fatalf("at most 2 scanners should run at once, peak was %d", peak)
	}
}

func TestExecutorAppliesPerScannerTimeouts(t *testing.T) {
	var running, peak int32
	scanners := []Scanner{
		&slowScanner{stubScanner: stubScanner{name: "quick"}, hold: 10 * time.Millisecond, running: &running, peak: &peak},
		&slowScanner{stubScanner: stubScanner{name: "stuck"}, hold: time.Hour, running: &running, peak: &peak},
	}
	request := &ScanRequest{ArtifactPath: "/tmp/x", ArtifactType: "docker", Timeout: 10 * time.Second,
		ScannerTimeouts: map[string]time.Duration{"stuck": 50 * time.Millisecond}}
	start := time.Now()
	results, err := NewParallelExecutor().Execute(context.Background(), request, scanners)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the stuck scanner's own timeout was not applied")
	}
	failed := 0
	for _, r := range results {
		if _, ok := r.Metadata[ScanErrorMetadataKey]; ok {
			failed++
			if r.ScannerName != "stuck" {
				t.Fatalf("wrong scanner marked failed: %s", r.ScannerName)
			}
		}
	}
	if failed != 1 {
		t.Fatalf("the timed-out scanner should be marked failed, got %d failures", failed)
	}
}
