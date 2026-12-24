// Package leader runs singleton background jobs on exactly one replica at a
// time.
//
// Each job has a name. A replica becomes the job's leader by taking a
// PostgreSQL session-level advisory lock on a connection it keeps for as long
// as it leads. The lock belongs to that database session, so it is released
// when the leader stops, crashes or loses its network: PostgreSQL ends the
// session and another replica takes over at its next attempt. No extra table,
// clock or lease renewal is needed.
//
// The leader checks its connection every CheckEvery. When the check fails it
// cancels the job's context and discards the connection, so a replica that
// cannot reach the database stops acting as leader within about CheckEvery
// plus the database's TCP keepalive window. A short overlap is still possible
// during a network partition (the old leader notices late while a new one has
// already taken the lock), so jobs run under an Elector must be idempotent:
// claim rows with SELECT ... FOR UPDATE SKIP LOCKED, use upserts, and so on.
//
// Session-level locks need a session that lasts: connect through a session
// pooler (or directly), not a transaction-mode PgBouncer.
package leader

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"hash/fnv"
	"log/slog"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/metrics"
)

// lockClass is the first key of the two-key advisory lock form. PostgreSQL
// keeps two-key locks apart from single bigint keys (such as the migration
// and bootstrap locks), so job names can never collide with those.
const lockClass = 0x5353 // "SS"

// Elector runs jobs under leader election.
type Elector struct {
	DB *sql.DB
	// RetryEvery is how often a follower tries to become leader (default 15s).
	RetryEvery time.Duration
	// CheckEvery is how often the leader checks its connection (default 5s).
	CheckEvery time.Duration

	mu      sync.Mutex
	leading map[string]bool
}

// New returns an Elector with the default intervals.
func New(db *sql.DB) *Elector {
	return &Elector{DB: db}
}

// Key is the advisory lock key for a job name.
func Key(name string) int32 {
	h := fnv.New32a()
	h.Write([]byte("securestor/leader/" + name))
	return int32(h.Sum32())
}

// Leading reports whether this replica currently leads the named job.
func (e *Elector) Leading(name string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leading[name]
}

// Held reports which of the named jobs some replica leads now, read from the
// locks PostgreSQL holds for them.
func (e *Elector) Held(ctx context.Context, names []string) (map[string]bool, error) {
	rows, err := e.DB.QueryContext(database.WithSystemScope(ctx), `SELECT objid::bigint FROM pg_locks
		WHERE locktype = 'advisory' AND classid = $1 AND objsubid = 2 AND granted
		  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`, lockClass)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	held := map[uint32]bool{}
	for rows.Next() {
		var key int64
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		held[uint32(key)] = true
	}
	out := make(map[string]bool, len(names))
	for _, name := range names {
		out[name] = held[uint32(Key(name))]
	}
	return out, rows.Err()
}

func (e *Elector) setLeading(name string, on bool) {
	e.mu.Lock()
	if e.leading == nil {
		e.leading = map[string]bool{}
	}
	e.leading[name] = on
	e.mu.Unlock()
	v := 0.0
	if on {
		v = 1
	}
	metrics.Leader.WithLabelValues(name).Set(v)
}

// Run blocks until ctx ends. Whenever this replica holds the named job's
// lock it runs job with a context that is cancelled when leadership is lost
// or ctx ends; Run waits for job to return before trying again. A job that
// returns on its own is restarted while this replica still leads.
func (e *Elector) Run(ctx context.Context, name string, job func(ctx context.Context)) {
	retry := e.RetryEvery
	if retry <= 0 {
		retry = 15 * time.Second
	}
	for {
		if err := e.lead(ctx, name, job); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "leader election attempt failed", "component", "leader", "job", name, "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
	}
}

// Go runs Run in a goroutine and returns a function that waits for it to end.
func (e *Elector) Go(ctx context.Context, name string, job func(ctx context.Context)) (wait func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.Run(ctx, name, job)
	}()
	return func() { <-done }
}

// lead tries once to take the lock and, if it gets it, runs the job until
// leadership is lost or ctx ends.
func (e *Elector) lead(ctx context.Context, name string, job func(ctx context.Context)) error {
	sys := database.WithSystemScope(ctx)
	conn, err := e.DB.Conn(sys)
	if err != nil {
		return err
	}
	// The connection is always discarded rather than returned to the pool:
	// a pooled session would keep the lock, and a broken one must not be reused.
	defer discard(conn)

	key := Key(name)
	var got bool
	if err := conn.QueryRowContext(sys, `SELECT pg_try_advisory_lock($1, $2)`, lockClass, key).Scan(&got); err != nil {
		return err
	}
	if !got {
		return nil
	}
	e.setLeading(name, true)
	defer e.setLeading(name, false)
	slog.InfoContext(ctx, "leadership acquired", "component", "leader", "job", name)

	jobCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for jobCtx.Err() == nil {
			job(jobCtx)
			select {
			case <-jobCtx.Done():
			case <-time.After(time.Second):
			}
		}
	}()

	check := e.CheckEvery
	if check <= 0 {
		check = 5 * time.Second
	}
	t := time.NewTicker(check)
	defer t.Stop()
	var lost error
	for lost == nil && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-t.C:
			pctx, pcancel := context.WithTimeout(sys, check)
			lost = conn.PingContext(pctx)
			pcancel()
		}
	}
	cancel()
	<-done
	if lost != nil {
		slog.WarnContext(ctx, "leadership lost", "component", "leader", "job", name, "error", lost)
		return nil
	}
	// Orderly stop: release the lock so another replica takes over at once.
	uctx, ucancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ucancel()
	_, _ = conn.ExecContext(database.WithSystemScope(uctx), `SELECT pg_advisory_unlock($1, $2)`, lockClass, key)
	slog.InfoContext(ctx, "leadership released", "component", "leader", "job", name)
	return nil
}

// discard closes the connection and drops it from the pool, which ends the
// database session and with it any advisory lock still held.
// (Conn.Raw closes the connection when its function returns ErrBadConn.)
func discard(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close() // already closed; returns sql.ErrConnDone
}
