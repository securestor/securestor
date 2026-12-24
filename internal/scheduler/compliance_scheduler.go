package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/service"
)

// The compliance jobs.
const (
	JobRetention     = "retention"
	JobErasure       = "erasure"
	JobNotifications = "notifications"
)

var (
	// ErrSchedulerNotRunning means this server does not run the jobs: another
	// replica does, or the scheduler is stopped.
	ErrSchedulerNotRunning = errors.New("the compliance jobs do not run on this server right now")
	// ErrUnknownJob means there is no such job.
	ErrUnknownJob = errors.New("unknown job")
	// ErrJobRunning means the job is already running.
	ErrJobRunning = errors.New("this job is already running")
)

// ComplianceScheduler runs the compliance jobs: retention rules, scheduled
// erasures and retention notifications.
type ComplianceScheduler struct {
	retentionSvc *service.RetentionService
	notifySvc    *service.NotificationService
	retention    *service.RetentionEngine
	erasure      *service.ErasureService

	jobs []*complianceJob
	now  func() time.Time

	mu       sync.Mutex // guards running and stopChan
	running  bool
	stopChan chan struct{}
	wg       sync.WaitGroup
}

// complianceJob is one periodic job and what happened when it last ran.
type complianceJob struct {
	name     string
	interval time.Duration
	atStart  bool // also run when the scheduler starts
	timeout  time.Duration
	run      func(ctx context.Context) error

	mu       sync.Mutex
	active   bool
	lastRun  time.Time
	lastTook time.Duration
	failed   bool
	nextRun  time.Time
}

// ComplianceJobStatus is a job's state. It covers every organization's work, so it
// says only whether a run succeeded, not what it touched.
type ComplianceJobStatus struct {
	Job             string     `json:"job"`
	IntervalSeconds int64      `json:"interval_seconds"`
	Active          bool       `json:"active"`
	LastRun         *time.Time `json:"last_run,omitempty"` // since this server took over the jobs
	LastDurationMs  int64      `json:"last_duration_ms,omitempty"`
	LastFailed      bool       `json:"last_failed,omitempty"`
	NextRun         *time.Time `json:"next_run,omitempty"`
}

// SchedulerStatus is the scheduler's state on this server.
type SchedulerStatus struct {
	Running bool                  `json:"running"`
	Jobs    []ComplianceJobStatus `json:"jobs"`
}

// SchedulerConfig holds configuration for the compliance scheduler
type SchedulerConfig struct {
	RetentionInterval    time.Duration `json:"retention_interval"`    // How often to look for retention rules that are due
	ErasureInterval      time.Duration `json:"erasure_interval"`      // How often to run erasure requests that are due
	NotificationInterval time.Duration `json:"notification_interval"` // How often to send retention notifications
}

// DefaultSchedulerConfig returns default scheduler configuration
func DefaultSchedulerConfig() SchedulerConfig {
	return SchedulerConfig{
		RetentionInterval:    24 * time.Hour,
		ErasureInterval:      6 * time.Hour,
		NotificationInterval: 4 * time.Hour,
	}
}

// NewComplianceScheduler creates a new compliance scheduler
func NewComplianceScheduler(retentionSvc *service.RetentionService, notifySvc *service.NotificationService, config SchedulerConfig) *ComplianceScheduler {
	cs := &ComplianceScheduler{retentionSvc: retentionSvc, notifySvc: notifySvc, now: time.Now}
	cs.jobs = []*complianceJob{
		{name: JobRetention, interval: config.RetentionInterval, atStart: true, timeout: 30 * time.Minute, run: cs.enforceRetentionPolicies},
		{name: JobErasure, interval: config.ErasureInterval, timeout: 30 * time.Minute, run: cs.processErasureRequests},
		{name: JobNotifications, interval: config.NotificationInterval, atStart: true, timeout: 15 * time.Minute, run: cs.sendRetentionNotifications},
	}
	return cs
}

// SetJobs gives the scheduler the retention engine (enabled rules run once
// a day) and the erasure service (scheduled requests run when due).
func (cs *ComplianceScheduler) SetJobs(retention *service.RetentionEngine, erasure *service.ErasureService) {
	cs.retention, cs.erasure = retention, erasure
}

// Start begins the compliance scheduler
func (cs *ComplianceScheduler) Start() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.running {
		return errors.New("scheduler is already running")
	}
	cs.running = true
	cs.stopChan = make(chan struct{}) // fresh each start, so the scheduler can run again after Stop
	for _, j := range cs.jobs {
		slog.Info("compliance job scheduled", "component", "compliance_scheduler", "job", j.name, "interval", j.interval)
		cs.wg.Add(1)
		go cs.loop(j, cs.stopChan)
	}
	return nil
}

// Stop stops the scheduler, after the jobs that are running have finished.
func (cs *ComplianceScheduler) Stop() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if !cs.running {
		return errors.New("scheduler is not running")
	}
	close(cs.stopChan)
	cs.wg.Wait()
	cs.running = false
	slog.Info("compliance scheduler stopped", "component", "compliance_scheduler")
	return nil
}

// Run runs the jobs until ctx ends. Under leader election (internal/leader)
// only the leading replica runs them; it stops when leadership is lost.
func (cs *ComplianceScheduler) Run(ctx context.Context) {
	if err := cs.Start(); err != nil {
		slog.WarnContext(ctx, "compliance scheduler start failed", "component", "compliance_scheduler", "error", err)
		return
	}
	<-ctx.Done()
	if err := cs.Stop(); err != nil {
		slog.WarnContext(ctx, "compliance scheduler stop failed", "component", "compliance_scheduler", "error", err)
	}
}

func (cs *ComplianceScheduler) loop(j *complianceJob, stop <-chan struct{}) {
	defer cs.wg.Done()
	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()
	j.setNext(cs.now().Add(j.interval))
	if j.atStart && j.begin() {
		cs.execute(j)
	}
	for {
		select {
		case <-ticker.C:
			j.setNext(cs.now().Add(j.interval))
			if j.begin() {
				cs.execute(j)
			}
		case <-stop:
			return
		}
	}
}

// begin claims the job; false means it is already running.
func (j *complianceJob) begin() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.active {
		return false
	}
	j.active = true
	return true
}

func (j *complianceJob) setNext(t time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.nextRun = t
}

// execute runs a job claimed with begin and records the outcome.
func (cs *ComplianceScheduler) execute(j *complianceJob) {
	started := cs.now()
	err := errors.New("the job stopped unexpectedly")
	defer func() {
		if r := recover(); r != nil {
			slog.Error("compliance job panicked", "component", "compliance_scheduler", "job", j.name, "panic", r)
		}
		j.mu.Lock()
		defer j.mu.Unlock()
		j.active, j.lastRun, j.lastTook, j.failed = false, started, cs.now().Sub(started), err != nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), j.timeout)
	defer cancel()
	err = j.run(ctx)
}

// enforceRetentionPolicies runs the enabled retention rules that have not
// run in the last day.
func (cs *ComplianceScheduler) enforceRetentionPolicies(ctx context.Context) error {
	if cs.retention == nil {
		return nil
	}
	runs, errs := cs.retention.RunDue(ctx, 23*time.Hour)
	for _, err := range errs {
		slog.ErrorContext(ctx, "retention run failed", "component", "compliance_scheduler", "error", err)
	}
	if runs > 0 || len(errs) > 0 {
		slog.InfoContext(ctx, "retention rules run", "component", "compliance_scheduler", "runs", runs, "failed", len(errs))
	}
	return errors.Join(errs...)
}

// processErasureRequests runs scheduled erasure requests whose time has come.
func (cs *ComplianceScheduler) processErasureRequests(ctx context.Context) error {
	if cs.erasure == nil {
		return nil
	}
	runs, errs := cs.erasure.RunDue(ctx)
	for _, err := range errs {
		slog.ErrorContext(ctx, "scheduled erasure failed", "component", "compliance_scheduler", "error", err)
	}
	if runs > 0 {
		slog.InfoContext(ctx, "scheduled erasures run", "component", "compliance_scheduler", "runs", runs)
	}
	return errors.Join(errs...)
}

// sendRetentionNotifications sends the retention notifications that are
// pending, including those that failed before.
func (cs *ComplianceScheduler) sendRetentionNotifications(ctx context.Context) error {
	if cs.retentionSvc == nil || cs.notifySvc == nil {
		return nil
	}
	err := cs.notifySvc.ProcessPendingNotifications(ctx)
	if err != nil {
		slog.WarnContext(ctx, "pending retention notifications processing failed", "component", "compliance_scheduler", "error", err)
	}
	return err
}

// Status returns what the scheduler is doing on this server.
func (cs *ComplianceScheduler) Status() SchedulerStatus {
	// Not cs.mu: Stop holds it while running jobs finish.
	st := SchedulerStatus{Running: cs.isRunning(), Jobs: []ComplianceJobStatus{}}
	for _, j := range cs.jobs {
		j.mu.Lock()
		s := ComplianceJobStatus{Job: j.name, IntervalSeconds: int64(j.interval / time.Second), Active: j.active}
		if !j.lastRun.IsZero() {
			at := j.lastRun.UTC()
			s.LastRun, s.LastDurationMs, s.LastFailed = &at, j.lastTook.Milliseconds(), j.failed
		}
		if st.Running && !j.nextRun.IsZero() {
			next := j.nextRun.UTC()
			s.NextRun = &next
		}
		j.mu.Unlock()
		st.Jobs = append(st.Jobs, s)
	}
	return st
}

// isRunning reports false while the scheduler is stopping.
func (cs *ComplianceScheduler) isRunning() bool {
	if !cs.mu.TryLock() {
		return false
	}
	defer cs.mu.Unlock()
	return cs.running
}

// Trigger starts a job now, besides its schedule. Like a scheduled run it
// only does what is due; it returns before the job ends (see Status).
func (cs *ComplianceScheduler) Trigger(name string) error {
	var job *complianceJob
	for _, j := range cs.jobs {
		if j.name == name {
			job = j
		}
	}
	if job == nil {
		return ErrUnknownJob
	}
	if !cs.mu.TryLock() { // starting or stopping
		return ErrSchedulerNotRunning
	}
	defer cs.mu.Unlock()
	if !cs.running {
		return ErrSchedulerNotRunning
	}
	if !job.begin() {
		return ErrJobRunning
	}
	slog.Info("compliance job started by hand", "component", "compliance_scheduler", "job", name)
	cs.wg.Add(1)
	go func() {
		defer cs.wg.Done()
		cs.execute(job)
	}()
	return nil
}
