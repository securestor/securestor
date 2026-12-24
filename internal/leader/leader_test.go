package leader

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

func TestKeyIsStableAndDistinct(t *testing.T) {
	if Key("compliance") != Key("compliance") {
		t.Fatal("key not stable")
	}
	seen := map[int32]string{}
	for _, n := range []string{"compliance", "tenant-purge", "audit-checkpoint", "replication-health", "scan-reaper"} {
		k := Key(n)
		if other, dup := seen[k]; dup {
			t.Fatalf("%s and %s share key %d", n, other, k)
		}
		seen[k] = n
	}
}

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	raw := os.Getenv("TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(strings.ToLower(u.Path), "test") {
		t.Fatalf("refusing to run: database name in TEST_DATABASE_URL must contain \"test\"")
	}
	db, err := sql.Open("postgres", raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Two replicas (two pools) compete for one job: exactly one runs it, and the
// other takes over once the first stops.
func TestOnlyOneReplicaLeadsAndFailoverWorks(t *testing.T) {
	dbA, dbB := testDB(t), testDB(t)
	name := "test-" + uuid.NewString()
	a := &Elector{DB: dbA, RetryEvery: 50 * time.Millisecond, CheckEvery: 50 * time.Millisecond}
	b := &Elector{DB: dbB, RetryEvery: 50 * time.Millisecond, CheckEvery: 50 * time.Millisecond}

	var running, maxRunning, runsA, runsB atomic.Int32
	job := func(counter *atomic.Int32) func(context.Context) {
		return func(ctx context.Context) {
			counter.Add(1)
			n := running.Add(1)
			for {
				m := maxRunning.Load()
				if n <= m || maxRunning.CompareAndSwap(m, n) {
					break
				}
			}
			<-ctx.Done()
			running.Add(-1)
		}
	}

	ctxA, stopA := context.WithCancel(context.Background())
	waitA := a.Go(ctxA, name, job(&runsA))
	waitFor(t, "A to lead", func() bool { return a.Leading(name) })

	ctxB, stopB := context.WithCancel(context.Background())
	defer stopB()
	waitB := b.Go(ctxB, name, job(&runsB))
	time.Sleep(300 * time.Millisecond)
	if b.Leading(name) || runsB.Load() != 0 {
		t.Fatal("B ran the job while A led it")
	}

	stopA()
	waitA()
	waitFor(t, "B to take over", func() bool { return b.Leading(name) && runsB.Load() == 1 })
	if maxRunning.Load() != 1 {
		t.Fatalf("job ran on %d replicas at once", maxRunning.Load())
	}
	stopB()
	waitB()
	if running.Load() != 0 {
		t.Fatal("job still running after stop")
	}
}

// A leader whose database session dies stops its job.
func TestLeaderStopsWhenItsSessionDies(t *testing.T) {
	db := testDB(t)
	name := "test-" + uuid.NewString()
	e := &Elector{DB: db, RetryEvery: time.Hour, CheckEvery: 50 * time.Millisecond}
	stopped := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.Run(ctx, name, func(jctx context.Context) {
		<-jctx.Done()
		select {
		case <-stopped:
		default:
			close(stopped)
		}
	})
	waitFor(t, "leadership", func() bool { return e.Leading(name) })
	// Any replica can see that some replica leads the job
	other := name + "-idle"
	held, err := (&Elector{DB: testDB(t)}).Held(ctx, []string{name, other})
	if err != nil || !held[name] || held[other] {
		t.Fatalf("held: %v err=%v", held, err)
	}

	// Kill the session holding the lock, as a network failure or failover would.
	if _, err := db.Exec(`SELECT pg_terminate_backend(pid) FROM pg_locks
		WHERE locktype = 'advisory' AND classid = $1 AND objid = $2::oid AND objsubid = 2`,
		lockClass, uint32(Key(name))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("job kept running after the leader's session died")
	}
	waitFor(t, "leadership to be dropped", func() bool { return !e.Leading(name) })
}
