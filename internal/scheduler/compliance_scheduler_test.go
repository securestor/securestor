package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"
)

func testScheduler(run func(context.Context) error) *ComplianceScheduler {
	cs := NewComplianceScheduler(nil, nil, DefaultSchedulerConfig())
	cs.jobs = []*complianceJob{{name: "job", interval: time.Hour, timeout: time.Minute, run: run}}
	return cs
}

func waitIdle(t *testing.T, cs *ComplianceScheduler) ComplianceJobStatus {
	t.Helper()
	for i := 0; i < 500; i++ {
		if s := cs.Status().Jobs[0]; !s.Active && s.LastRun != nil {
			return s
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return ComplianceJobStatus{}
}

func TestSchedulerReportsRealRuns(t *testing.T) {
	release, result := make(chan struct{}), errors.New("boom")
	cs := testScheduler(func(context.Context) error { <-release; return result })

	if err := cs.Trigger("job"); !errors.Is(err, ErrSchedulerNotRunning) {
		t.Errorf("before start: %v", err)
	}
	if st := cs.Status(); st.Running || st.Jobs[0].LastRun != nil || st.Jobs[0].NextRun != nil {
		t.Errorf("before start: %+v", st)
	}
	if err := cs.Start(); err != nil {
		t.Fatal(err)
	}
	if err := cs.Trigger("other"); !errors.Is(err, ErrUnknownJob) {
		t.Errorf("unknown job: %v", err)
	}
	if err := cs.Trigger("job"); err != nil {
		t.Fatal(err)
	}
	if err := cs.Trigger("job"); !errors.Is(err, ErrJobRunning) {
		t.Errorf("second trigger: %v", err)
	}
	if st := cs.Status(); !st.Running || !st.Jobs[0].Active || st.Jobs[0].IntervalSeconds != 3600 {
		t.Errorf("while running: %+v", st)
	}

	// Stop waits for the job, and status still answers meanwhile
	stopped := make(chan struct{})
	go func() { _ = cs.Stop(); close(stopped) }()
	time.Sleep(10 * time.Millisecond)
	_ = cs.Status()
	select {
	case <-stopped:
		t.Error("stopped while a job was running")
	default:
	}
	close(release)
	<-stopped
	if s := waitIdle(t, cs); !s.LastFailed {
		t.Errorf("failure not reported: %+v", s)
	}

	// It can start again, e.g. when this replica leads again
	result = nil
	if err := cs.Start(); err != nil {
		t.Fatal(err)
	}
	defer cs.Stop()
	if err := cs.Trigger("job"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if s := waitIdle(t, cs); s.LastFailed || cs.Status().Jobs[0].NextRun == nil {
		t.Errorf("after a good run: %+v", s)
	}
}

func TestSchedulerSurvivesAPanickingJob(t *testing.T) {
	cs := testScheduler(func(context.Context) error { panic("x") })
	if err := cs.Start(); err != nil {
		t.Fatal(err)
	}
	defer cs.Stop()
	if err := cs.Trigger("job"); err != nil {
		t.Fatal(err)
	}
	if s := waitIdle(t, cs); !s.LastFailed {
		t.Errorf("panic reported as success: %+v", s)
	}
}
