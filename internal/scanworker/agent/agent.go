//go:build unix

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
	"github.com/securestor/securestor/internal/toolenv"
)

// drainTimeout is how long running jobs may continue once the worker is told
// to stop. Then they go back to the server for another worker.
var drainTimeout = 40 * time.Second

type agent struct {
	*Config
	client *client
	sm     *scanner.ScannerManager
	ready  atomic.Bool
}

// Run takes jobs until ctx ends.
func Run(ctx context.Context, c *Config) error {
	if err := toolenv.ProtectProcess(); err != nil {
		return err
	}
	if err := c.emptyWorkDir(); err != nil {
		return err
	}
	tmp := filepath.Join(c.WorkDir, "supervisor")
	if err := c.prepareData(tmp); err != nil {
		return err
	}
	c.confineUpdates(tmp)
	cl, err := newClient(c)
	if err != nil {
		return err
	}
	if !c.Update {
		scanner.UseGrypeDB(scanner.InstalledGrypeDB(ctx)) // never updates it
	}
	defer scanner.StartPrivateClamd(tmp)() // after the last job
	a := &agent{Config: c, client: cl, sm: scanner.NewScannerManager()}
	slog.Info("scan worker started", "component", "scan-worker", "worker", c.ID, "slots", c.Slots, "isolation", c.Isolation, "server", c.Server.Redacted())

	// Jobs may outlive ctx by drainTimeout.
	jobs, stopJobs := context.WithCancelCause(context.WithoutCancel(ctx))
	defer stopJobs(errStopped)

	var background, slots sync.WaitGroup
	spawn(&background, func() { a.report(ctx) })
	spawn(&background, func() {
		a.updateNow(ctx)
		if ctx.Err() != nil {
			return
		}
		a.ready.Store(true)
		a.hello(ctx)
		for i := range c.Slots {
			spawn(&slots, func() { a.work(ctx, jobs, i) })
		}
		a.maintainData(ctx)
	})
	<-ctx.Done()
	slog.Info("scan worker stopping; running jobs may finish", "component", "scan-worker", "limit", drainTimeout.String())
	background.Wait()
	drained := make(chan struct{})
	go func() { slots.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(drainTimeout):
		stopJobs(errStopped)
		<-drained
	}
	return nil
}

func spawn(wg *sync.WaitGroup, f func()) {
	wg.Add(1)
	go func() { defer wg.Done(); f() }()
}

// emptyWorkDir removes what an earlier run left behind. The folder must be the
// worker's own: it refuses one that holds anything else.
func (c *Config) emptyWorkDir() error {
	entries, err := os.ReadDir(c.WorkDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if name := e.Name(); !strings.HasPrefix(name, "job-") && name != "supervisor" && name != "lost+found" {
			return fmt.Errorf("SCAN_WORKER_DIR %s holds %q, which is not the worker's: give the worker an empty folder", c.WorkDir, name)
		}
	}
	for _, e := range entries {
		if e.Name() != "lost+found" {
			if err := os.RemoveAll(filepath.Join(c.WorkDir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// report tells every server what this worker has.
func (a *agent) report(ctx context.Context) {
	tick := time.NewTicker(scanworker.HelloEvery)
	defer tick.Stop()
	for {
		a.hello(ctx)
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

func (a *agent) hello(ctx context.Context) {
	status := scanner.LocalStatus(ctx, a.sm)
	if a.ready.Load() {
		a.noteMissingData(status)
	}
	a.client.hello(ctx, scanworker.Hello{Protocol: scanworker.Protocol, WorkerID: a.ID, Ready: a.ready.Load(), Slots: a.Slots,
		Isolation: a.Isolation, Status: status, Limits: true})
}

// noteMissingData marks the scanners whose database is not there.
func (a *agent) noteMissingData(status *scanner.WorkerStatus) {
	for _, set := range []struct{ name, program, message string }{
		{"trivy", "trivy", "Trivy's vulnerability database has not been downloaded"},
		{"depscan", "depscan", "dep-scan's vulnerability database has not been downloaded"},
	} {
		if a.current(set.name) != "" || set.name == "depscan" && a.DepScanDB == "off" {
			continue
		}
		for i := range status.Tools {
			t := &status.Tools[i]
			for _, p := range t.Programs {
				if p.Name == set.program && t.Status == scanner.ToolHealthy {
					t.Status, t.Message = scanner.ToolDegraded, set.message
				}
			}
		}
	}
}

// work is one slot: it takes a job, does it, and takes the next.
func (a *agent) work(ctx, jobs context.Context, slot int) {
	for n := slot; ctx.Err() == nil; n++ {
		server, offer, err := a.client.claim(ctx, n)
		if err != nil {
			if ctx.Err() == nil {
				a.client.logProblem("take a job", err)
				sleep(ctx, 3*time.Second)
			}
			continue
		}
		if offer != nil {
			a.do(jobs, server, offer)
		}
	}
}

func (a *agent) do(ctx context.Context, server *endpoint, offer *scanworker.Offer) {
	start := time.Now()
	timeout := max(time.Duration(offer.TimeoutMS)*time.Millisecond, time.Second)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ctx, lost := context.WithCancelCause(ctx)
	defer lost(nil)
	go a.renew(ctx, lost, server, offer)

	res, err := a.execute(ctx, server, offer, timeout)
	switch cause := context.Cause(ctx); {
	case err == nil:
	case errors.Is(cause, errStopped):
		server.release(offer)
		slog.Info("job given back", "component", "scan-worker", "job", offer.ID)
		return
	case errors.Is(cause, errJobGone):
		slog.Info("job canceled by the server", "component", "scan-worker", "job", offer.ID)
		return
	case errors.Is(cause, context.DeadlineExceeded):
		res = &scanner.JobResult{Error: "the scan did not finish within its time limit"}
	default:
		// Not this job's fault, such as a lost connection: let another try.
		slog.Warn("job failed on this worker", "component", "scan-worker", "job", offer.ID, "error", err)
		return
	}
	if err := server.result(offer, res); err != nil {
		slog.Error("result not delivered", "component", "scan-worker", "job", offer.ID, "error", err)
		return
	}
	slog.Info("job done", "component", "scan-worker", "job", offer.ID, "kind", offer.Job.Kind, "took", time.Since(start).Round(time.Millisecond).String(), "failed", res.Error != "")
}

// execute fetches the job's files into a scratch folder and runs the job there.
func (a *agent) execute(ctx context.Context, server *endpoint, offer *scanworker.Offer, timeout time.Duration) (*scanner.JobResult, error) {
	scratch, err := os.MkdirTemp(a.WorkDir, "job-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := os.RemoveAll(scratch); err != nil {
			slog.Error("scratch folder not removed", "component", "scan-worker", "error", err)
		}
	}()
	var files []string
	for i, f := range offer.Files {
		// A folder per file: two files can have the same name.
		dir := filepath.Join(scratch, "in", fmt.Sprint(i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		path := filepath.Join(dir, fileName(f.Name))
		if err := server.fetch(ctx, offer, i, path); err != nil {
			return nil, err
		}
		files = append(files, path)
	}
	return a.runSandboxed(ctx, offer.Job, scratch, files, timeout)
}

// fileName keeps a name, which can come from a user, inside its folder.
func fileName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == '/' || r == 0x7f {
			return '_'
		}
		return r
	}, name)
	if name == "" || name == "." || name == ".." || len(name) > 255 {
		return "artifact"
	}
	return name
}

// renew keeps the job while it runs, and ends it when the server no longer
// wants it or cannot be reached for so long that it has given it away.
func (a *agent) renew(ctx context.Context, lost context.CancelCauseFunc, server *endpoint, offer *scanworker.Offer) {
	every := max(time.Duration(offer.RenewMS)*time.Millisecond, 100*time.Millisecond)
	failures := 0
	for {
		if !sleep(ctx, every) {
			return
		}
		switch err := server.renew(ctx, offer); {
		case err == nil:
			failures = 0
		case errors.Is(err, errJobGone):
			lost(errJobGone)
			return
		default:
			if failures++; failures >= 3 {
				lost(errJobGone)
				return
			}
		}
	}
}

// sleep waits for d and reports whether ctx is still running.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
