package backup

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
)

// Kinds and states of a run.
const (
	KindBackup = "backup"
	KindCheck  = "check"

	RunRunning   = "running"
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
)

// ErrBusy is returned while a backup or a check runs on some replica.
var ErrBusy = errors.New("a backup or a check is already running")

// interrupted is what a run that never finished is reported as.
const interrupted = "The server stopped before this finished."

// Run is a backup, or the check of one, as recorded in backup_runs.
type Run struct {
	ID         uuid.UUID  `json:"run_id"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	BackupID   *uuid.UUID `json:"backup_id,omitempty"`
	DBObjects  int        `json:"db_objects"`
	BlobFiles  int        `json:"blob_files"`
	Error      string     `json:"error,omitempty"`
}

// Scheduler makes the scheduled backups, and backups and checks on request.
// One runs at a time across all replicas: they compete for a PostgreSQL
// advisory lock. A backup that succeeded within the interval, however it was
// started, makes the scheduled one wait.
type Scheduler struct {
	Engine   *Engine
	DB       *sql.DB
	Interval time.Duration

	ctx    context.Context // of requested runs: they outlive the request
	cancel context.CancelFunc
}

const scheduleLockKey = 0x5ec0b4c7 // arbitrary, fixed

// lockWait is how long a request waits for a lock that no recorded run explains.
const lockWait = 3 * time.Second

// NewScheduler creates a scheduler.
func NewScheduler(e *Engine, db *sql.DB, interval time.Duration) *Scheduler {
	ctx, cancel := context.WithCancel(database.WithSystemScope(context.Background()))
	return &Scheduler{Engine: e, DB: db, Interval: interval, ctx: ctx, cancel: cancel}
}

// Run blocks until ctx is cancelled, which also ends backups and checks that
// were started on request.
func (s *Scheduler) Run(ctx context.Context) {
	defer s.cancel()
	check := s.Interval / 24
	if check < time.Minute {
		check = time.Minute
	}
	if check > time.Hour {
		check = time.Hour
	}
	t := time.NewTicker(check)
	defer t.Stop()
	for {
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "scheduled backup failed", "component", "backup", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce makes a backup if one is due and nothing else runs.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	unlock, err := s.lock(ctx)
	if errors.Is(err, ErrBusy) {
		return nil // another replica is running it
	}
	if err != nil {
		return err
	}
	defer unlock()
	var last sql.NullTime
	if err := s.DB.QueryRowContext(ctx, `SELECT max(finished_at) FROM backup_runs WHERE kind = 'backup' AND status = 'succeeded'`).Scan(&last); err != nil {
		return err
	}
	if last.Valid && time.Since(last.Time) < s.Interval {
		return nil
	}
	id, err := s.begin(ctx, KindBackup, nil)
	if err != nil {
		return err
	}
	return s.backup(ctx, id)
}

// StartBackup starts a backup and returns its run.
func (s *Scheduler) StartBackup(ctx context.Context) (uuid.UUID, error) {
	return s.start(ctx, KindBackup, nil, s.backup)
}

// StartCheck starts a full read of a backup and returns its run.
func (s *Scheduler) StartCheck(ctx context.Context, backupID uuid.UUID) (uuid.UUID, error) {
	return s.start(ctx, KindCheck, &backupID, func(ctx context.Context, run uuid.UUID) error {
		rep, err := s.Engine.Verify(ctx, backupID)
		if rep == nil {
			rep = &VerifyReport{}
		}
		return s.finish(ctx, run, &backupID, 0, rep, err)
	})
}

func (s *Scheduler) start(ctx context.Context, kind string, backupID *uuid.UUID, work func(context.Context, uuid.UUID) error) (uuid.UUID, error) {
	unlock, err := s.lockForRequest(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	run, err := s.begin(database.WithSystemScope(ctx), kind, backupID)
	if err != nil {
		unlock()
		return uuid.Nil, err
	}
	go func() {
		defer unlock()
		if err := work(s.ctx, run); err != nil {
			slog.ErrorContext(s.ctx, "requested run failed", "component", "backup", "kind", kind, "run_id", run, "error", err)
		}
	}()
	return run, nil
}

// lockForRequest takes the lock, whose connection must outlive the request. A run is recorded as
// finished a moment before its lock is free, and the schedule takes the lock to see whether a backup
// is due. Neither is a reason to refuse: only a recorded run is.
func (s *Scheduler) lockForRequest(ctx context.Context) (func(), error) {
	for deadline := time.Now().Add(lockWait); ; {
		unlock, err := s.lock(s.ctx)
		if !errors.Is(err, ErrBusy) || time.Now().After(deadline) {
			return unlock, err
		}
		var running bool
		if err := s.DB.QueryRowContext(database.WithSystemScope(ctx), `SELECT EXISTS (SELECT 1 FROM backup_runs WHERE status = 'running')`).Scan(&running); err != nil {
			return nil, err
		}
		if running {
			return nil, ErrBusy
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// lock takes the lock that lets one run happen at a time, or returns ErrBusy.
func (s *Scheduler) lock(ctx context.Context) (func(), error) {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, scheduleLockKey).Scan(&got); err != nil {
		conn.Close()
		return nil, err
	}
	if !got {
		conn.Close()
		return nil, ErrBusy
	}
	return func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, scheduleLockKey)
		conn.Close()
	}, nil
}

// begin records a run. The caller holds the lock, so a run still recorded as
// running belongs to a server that stopped.
func (s *Scheduler) begin(ctx context.Context, kind string, backupID *uuid.UUID) (uuid.UUID, error) {
	if _, err := s.DB.ExecContext(ctx, `UPDATE backup_runs SET status = 'failed', finished_at = NOW(), error = $1 WHERE status = 'running'`, interrupted); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	host, _ := os.Hostname()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO backup_runs (run_id, kind, backup_id, started_at, status, host) VALUES ($1, $2, $3, NOW(), 'running', $4)`,
		id, kind, backupID, host)
	return id, err
}

func (s *Scheduler) backup(ctx context.Context, run uuid.UUID) error {
	m, err := s.Engine.Create(ctx)
	if err != nil {
		return s.finish(ctx, run, nil, 0, &VerifyReport{}, err)
	}
	return s.finish(ctx, run, &m.ID, m.Size(), &VerifyReport{}, nil)
}

// finish records a run's outcome and returns the run's own error, if any.
func (s *Scheduler) finish(ctx context.Context, run uuid.UUID, backupID *uuid.UUID, size int64, rep *VerifyReport, runErr error) error {
	status, msg := RunSucceeded, ""
	if runErr != nil {
		status, msg = RunFailed, runErr.Error()
		if ctx.Err() != nil {
			msg = interrupted
		}
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	_, err := s.DB.ExecContext(wctx, `UPDATE backup_runs SET finished_at = NOW(), status = $2, error = NULLIF($3, ''), backup_id = $4,
		size_bytes = $5, db_objects = $6, blob_files = $7 WHERE run_id = $1`,
		run, status, msg, backupID, size, rep.DBObjects, rep.BlobFiles)
	if runErr != nil {
		return runErr
	}
	return err
}

// State is what runs now and how the last runs ended.
type State struct {
	Running     *Run
	LastBackup  *Run       // the last backup that finished
	LastSuccess *time.Time // when a backup last succeeded
	Checks      map[uuid.UUID]*Run
}

// State reads the runs of every replica.
func (s *Scheduler) State(ctx context.Context) (*State, error) {
	ctx = database.WithSystemScope(ctx)
	// The lock and the runs are read one after the other, and a run can start in between. Its server
	// has stopped only if the same run is found without a lock twice: a run that goes on has held
	// the lock all the time.
	var before uuid.UUID
	for {
		out, stopped, err := s.readState(ctx)
		if err != nil || stopped == uuid.Nil || stopped == before {
			return out, err
		}
		before = stopped
	}
}

// readState reads the state once. stopped is the newest run that is recorded as running although
// nothing held the lock.
func (s *Scheduler) readState(ctx context.Context) (out *State, stopped uuid.UUID, err error) {
	var held bool
	if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = $1::bigint::oid
		AND objsubid = 1 AND granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))`, int64(scheduleLockKey)).Scan(&held); err != nil {
		return nil, uuid.Nil, err
	}
	out = &State{Checks: map[uuid.UUID]*Run{}}
	// The newest backup, and the newest check of each backup, newest first. The last success comes
	// with them: on its own it could miss a backup that is finished in the list.
	rows, err := s.DB.QueryContext(ctx, `SELECT r.*, (SELECT max(finished_at) FROM backup_runs WHERE kind = 'backup' AND status = 'succeeded') FROM (
			SELECT DISTINCT ON (kind, status = 'running', CASE WHEN kind = 'check' THEN backup_id END)
				run_id, kind, status, started_at, finished_at, backup_id, COALESCE(db_objects, 0), COALESCE(blob_files, 0), COALESCE(error, '')
			FROM backup_runs
			ORDER BY kind, status = 'running', CASE WHEN kind = 'check' THEN backup_id END, started_at DESC) r
		ORDER BY started_at DESC`)
	if err != nil {
		return nil, uuid.Nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Run
		if err := rows.Scan(&r.ID, &r.Kind, &r.Status, &r.StartedAt, &r.FinishedAt, &r.BackupID, &r.DBObjects, &r.BlobFiles, &r.Error, &out.LastSuccess); err != nil {
			return nil, uuid.Nil, err
		}
		if r.Status == RunRunning {
			if held {
				if out.Running == nil {
					out.Running = &r
				}
				continue
			}
			if stopped == uuid.Nil {
				stopped = r.ID
			}
			r.Status, r.Error = RunFailed, interrupted
		}
		switch {
		case r.Kind == KindBackup && out.LastBackup == nil:
			out.LastBackup = &r
		case r.Kind == KindCheck && r.BackupID != nil && out.Checks[*r.BackupID] == nil:
			out.Checks[*r.BackupID] = &r
		}
	}
	return out, stopped, rows.Err()
}
