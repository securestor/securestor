package health

import (
	"context"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/replicate"
)

type fakeNodes map[string]replicate.NodeHealth

func (f fakeNodes) GetHealthStatus() map[string]replicate.NodeHealth { return f }

func TestReplicationNotConfiguredIsHealthy(t *testing.T) {
	hc := NewHealthChecker(nil, nil)
	h, nodes := hc.checkReplication(context.Background())
	if h.Status != "healthy" || len(nodes) != 0 {
		t.Fatalf("unconfigured replication: %+v %v", h, nodes)
	}
}

func TestReplicationReportsNodes(t *testing.T) {
	now := time.Now()
	hc := NewHealthChecker(nil, fakeNodes{
		"node1": {IsHealthy: true, LastCheck: now},
		"node2": {IsHealthy: false, LastCheck: now, FailureCount: 3},
	})
	_, nodes := hc.checkReplication(context.Background())
	if len(nodes) != 2 {
		t.Fatalf("nodes: %v", nodes)
	}
}

func TestRunStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { NewHealthChecker(nil, nil).Run(ctx); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
