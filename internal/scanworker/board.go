package scanworker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/metrics"
	"github.com/securestor/securestor/internal/scanner"
)

// ErrNoWorker means that no scan worker connected in time. The artifact was
// not scanned.
var ErrNoWorker = errors.New("no scan worker is connected, so the scan could not run")

// ErrNoTrustedWorker means that no worker may have the file. It was not scanned.
var ErrNoTrustedWorker = errors.New("files of this repository may not leave their storage zone, and no scan worker inside the zone is connected (SCAN_WORKER_ZONE_TOKEN), so the scan could not run")

const (
	workerGone     = 3 * HelloEvery // not heard of for this long: not connected
	forgetWorker   = time.Hour      // no longer listed
	maxJobAttempts = 3              // a file that crashes workers must not do so forever
	maxClaimWait   = 25 * time.Second
	defaultLease   = 45 * time.Second
	defaultWait    = 10 * time.Minute
)

// Board gives this server's jobs to workers. It implements scanner.Remote.
//
// Jobs live in memory, for as long as the scan that waits for them: when the
// server stops, the scan itself is what the durable scan queue runs again.
type Board struct {
	tokens  [][sha256.Size]byte
	trusted [][sha256.Size]byte // of workers inside the storage zones
	wait    time.Duration       // how long a job waits when no worker is connected
	lease   time.Duration

	mu      sync.Mutex
	changed chan struct{} // closed and replaced whenever something below changes
	workers map[string]*worker
	pending []*job
	jobs    map[string]*job
	last    *scanner.WorkerStatus
}

type worker struct {
	hello   Hello
	caps    map[string]bool
	seen    time.Time
	trusted bool
}

// may reports whether the worker may have files with the limits.
func (w *worker) may(l scanner.Limits) bool {
	return l == scanner.Limits{} || w.hello.Limits && (w.trusted || !l.Confined)
}

type job struct {
	id       string
	spec     *scanner.Job
	paths    []string
	files    []File
	deadline time.Time
	done     chan *scanner.JobResult

	// guarded by Board.mu
	attempts int
	workerID string // empty: pending
	token    [sha256.Size]byte
	lease    time.Time
}

// NewBoard returns a board whose workers present one of tokens.
func NewBoard(tokens []string, wait time.Duration) *Board {
	b := &Board{wait: wait, lease: defaultLease, changed: make(chan struct{}), workers: map[string]*worker{}, jobs: map[string]*job{}}
	for _, t := range tokens {
		b.tokens = append(b.tokens, sha256.Sum256([]byte(t)))
	}
	return b
}

// Trust adds tokens of workers that run inside the storage zones. Only they get
// files that may not leave their zone.
func (b *Board) Trust(tokens []string) {
	for _, t := range tokens {
		b.trusted = append(b.trusted, sha256.Sum256([]byte(t)))
	}
}

// noneFor is why no worker can have files with the limits, or nil if only
// none is connected.
func (b *Board) noneFor(l scanner.Limits) error {
	if l.Confined && len(b.trusted) == 0 {
		return ErrNoTrustedWorker
	}
	return nil
}

// notifyLocked wakes everyone who waits for a change.
func (b *Board) notifyLocked() {
	close(b.changed)
	b.changed = make(chan struct{})
}

func (b *Board) connectedLocked() []*worker {
	var out []*worker
	for id, w := range b.workers {
		switch age := time.Since(w.seen); {
		case age > forgetWorker:
			delete(b.workers, id)
		case age <= workerGone && w.hello.Ready:
			out = append(out, w)
		}
	}
	return out
}

// connectedForLocked lists the connected workers that may have files with the
// limits.
func (b *Board) connectedForLocked(l scanner.Limits) []*worker {
	return slices.DeleteFunc(b.connectedLocked(), func(w *worker) bool { return !w.may(l) })
}

// bestLocked is the connected worker that can do most, of those that may have
// files with the limits.
func (b *Board) bestLocked(l scanner.Limits) *worker {
	var best *worker
	for _, w := range b.connectedForLocked(l) {
		if best == nil || len(w.caps) > len(best.caps) || (len(w.caps) == len(best.caps) && w.hello.WorkerID < best.hello.WorkerID) {
			best = w
		}
	}
	return best
}

// Status implements scanner.Remote.
func (b *Board) Status() *scanner.WorkerStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	if best := b.bestLocked(scanner.Limits{}); best != nil {
		b.last = best.hello.Status
	}
	return b.last
}

// Can implements scanner.Remote.
func (b *Board) Can(l scanner.Limits, capability string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.ContainsFunc(b.connectedForLocked(l), func(w *worker) bool { return w.caps[capability] })
}

// WaitReady implements scanner.Remote.
func (b *Board) WaitReady(ctx context.Context) error {
	limits := scanner.LimitsOf(ctx)
	if err := b.noneFor(limits); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, b.wait)
	defer cancel()
	for {
		b.mu.Lock()
		ready, changed := len(b.connectedForLocked(limits)) > 0, b.changed
		b.mu.Unlock()
		if ready {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return noWorker(limits)
		}
	}
}

func noWorker(l scanner.Limits) error {
	if l.Confined {
		return ErrNoTrustedWorker
	}
	return ErrNoWorker
}

// scanTempName is the name of a scan's temporary file, which holds the IDs of
// the artifact and the scan.
var scanTempName = regexp.MustCompile(`^artifact-[0-9a-f-]{36}-[0-9a-f-]{36}`)

// Run implements scanner.Remote.
func (b *Board) Run(ctx context.Context, spec *scanner.Job, paths ...string) (*scanner.JobResult, error) {
	if err := b.noneFor(spec.Limits); err != nil {
		return nil, err
	}
	j := &job{id: randomHex(16), spec: spec, paths: paths, done: make(chan *scanner.JobResult, 1)}
	for _, path := range paths {
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("prepare the scan worker's files: %w", err)
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("prepare the scan worker's files: %s is not a file", filepath.Base(path))
		}
		j.files = append(j.files, File{Name: scanTempName.ReplaceAllString(filepath.Base(path), "artifact"), Size: st.Size()})
	}
	j.deadline = time.Now().Add(24 * time.Hour)
	if d, ok := ctx.Deadline(); ok {
		j.deadline = d
	}

	b.mu.Lock()
	b.jobs[j.id] = j
	b.pending = append(b.pending, j)
	b.notifyLocked()
	b.mu.Unlock()
	defer b.remove(j)

	check := time.NewTicker(time.Second)
	defer check.Stop()
	noWorkerSince := time.Now()
	for {
		select {
		case res := <-j.done:
			metrics.ScanWorkerJobs.WithLabelValues("completed").Inc()
			return res, nil
		case <-ctx.Done():
			metrics.ScanWorkerJobs.WithLabelValues("canceled").Inc()
			b.mu.Lock()
			waiting, connected := j.workerID == "", len(b.connectedForLocked(spec.Limits)) > 0
			b.mu.Unlock()
			switch {
			case waiting && !connected:
				return nil, fmt.Errorf("%w (the time limit of the scan has passed: %w)", noWorker(spec.Limits), ctx.Err())
			case waiting:
				return nil, fmt.Errorf("no scan worker was free before the scan's time limit: %w", ctx.Err())
			}
			return nil, fmt.Errorf("the scan worker did not finish in time: %w", ctx.Err())
		case now := <-check.C:
			b.mu.Lock()
			if len(b.connectedForLocked(spec.Limits)) > 0 || j.workerID != "" {
				noWorkerSince = now
			}
			err := b.checkLeaseLocked(j, now)
			b.mu.Unlock()
			if err == nil && now.Sub(noWorkerSince) > b.wait {
				err = noWorker(spec.Limits)
			}
			if err != nil {
				metrics.ScanWorkerJobs.WithLabelValues("failed").Inc()
				return nil, err
			}
		}
	}
}

// checkLeaseLocked gives the job to another worker when its worker went away.
func (b *Board) checkLeaseLocked(j *job, now time.Time) error {
	if j.workerID == "" || now.Before(j.lease) {
		return nil
	}
	slog.Warn("scan worker stopped answering; its job is given to another", "component", "scan-worker", "worker", j.workerID, "job", j.id, "kind", j.spec.Kind, "attempt", j.attempts)
	metrics.ScanWorkerJobs.WithLabelValues("lost").Inc()
	if j.attempts >= maxJobAttempts {
		return fmt.Errorf("the scan was abandoned: its scan worker stopped %d times before finishing", j.attempts)
	}
	b.requeueLocked(j)
	return nil
}

func (b *Board) requeueLocked(j *job) {
	j.workerID, j.token = "", [sha256.Size]byte{}
	b.pending = append([]*job{j}, b.pending...)
	b.notifyLocked()
}

func (b *Board) remove(j *job) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.jobs, j.id)
	b.dropPendingLocked(j)
}

func (b *Board) dropPendingLocked(j *job) {
	for i, p := range b.pending {
		if p == j {
			b.pending = append(b.pending[:i:i], b.pending[i+1:]...)
			return
		}
	}
}

// hello records a worker's report.
func (b *Board) hello(h Hello, trusted bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.workers[h.WorkerID]
	if old == nil {
		slog.Info("scan worker connected", "component", "scan-worker", "worker", h.WorkerID, "slots", h.Slots, "isolation", h.Isolation, "ready", h.Ready)
		if h.Isolation != IsolationSandbox {
			slog.Warn("scan worker runs scanners without file isolation", "component", "scan-worker", "worker", h.WorkerID)
		}
	}
	b.workers[h.WorkerID] = &worker{hello: h, caps: h.Status.Capabilities(), seen: time.Now(), trusted: trusted}
	if h.Ready || b.last == nil {
		b.last = h.Status
	}
	metrics.ScanWorkersConnected.Set(float64(len(b.connectedLocked())))
	b.notifyLocked()
}

// claim waits up to wait for a job the worker can do. trusted comes with every
// claim, so that no worker gets files by using the name of another.
func (b *Board) claim(ctx context.Context, workerID string, trusted bool, wait time.Duration) (*Offer, error) {
	timer := time.NewTimer(min(wait, maxClaimWait))
	defer timer.Stop()
	for {
		b.mu.Lock()
		w := b.workers[workerID]
		if w == nil {
			b.mu.Unlock()
			return nil, errUnknownWorker
		}
		w.seen = time.Now()
		if j := b.nextLocked(w, trusted); j != nil {
			offer := b.offerLocked(j, workerID)
			b.mu.Unlock()
			return offer, nil
		}
		changed := b.changed
		b.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			return nil, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// nextLocked is the first pending job for w. While workers differ, for example
// during an update, a job goes to one that has all the scanners it can get.
func (b *Board) nextLocked(w *worker, trusted bool) *job {
	if !trusted && w.trusted {
		return nil // another worker has this name
	}
next:
	for _, j := range b.pending {
		if !w.may(j.spec.Limits) || j.spec.Limits.Confined && !trusted {
			continue
		}
		best := b.bestLocked(j.spec.Limits)
		if best == nil {
			continue
		}
		for _, need := range j.spec.Needs {
			if best.caps[need] && !w.caps[need] {
				continue next
			}
		}
		return j
	}
	return nil
}

func (b *Board) offerLocked(j *job, workerID string) *Offer {
	b.dropPendingLocked(j)
	token := randomHex(32)
	j.token = sha256.Sum256([]byte(token))
	j.workerID, j.lease = workerID, time.Now().Add(b.lease)
	j.attempts++
	return &Offer{ID: j.id, Token: token, Job: j.spec, Files: j.files,
		TimeoutMS: time.Until(j.deadline).Milliseconds(), RenewMS: (b.lease / 3).Milliseconds()}
}

// jobFor returns the job a job token belongs to, while its worker holds it.
func (b *Board) jobFor(id, token string) *job {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.jobForLocked(id, token)
}

func (b *Board) jobForLocked(id, token string) *job {
	j := b.jobs[id]
	if j == nil || j.workerID == "" {
		return nil
	}
	if sum := sha256.Sum256([]byte(token)); subtle.ConstantTimeCompare(sum[:], j.token[:]) != 1 {
		return nil
	}
	return j
}

// update runs f on the job of a token, unless the job was taken away.
func (b *Board) update(id, token string, f func(*job)) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	j := b.jobForLocked(id, token)
	if j == nil {
		return false
	}
	f(j)
	return true
}

func (b *Board) renew(id, token string) bool {
	return b.update(id, token, func(j *job) { j.lease = time.Now().Add(b.lease) })
}

func (b *Board) finish(id, token string, res *scanner.JobResult) bool {
	return b.update(id, token, func(j *job) {
		delete(b.jobs, id)
		j.done <- res
	})
}

func (b *Board) release(id, token string) bool {
	return b.update(id, token, func(j *job) {
		j.attempts--
		b.requeueLocked(j)
	})
}

// WorkerInfo describes a worker for people.
type WorkerInfo struct {
	ID        string
	Connected bool
	Ready     bool
	Slots     int
	Busy      int
	Isolation string
	Trusted   bool // gets files that may not leave their storage zone
	Seen      time.Time
}

// Workers lists the workers heard of in the last hour.
func (b *Board) Workers() []WorkerInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.connectedLocked()
	busy := map[string]int{}
	for _, j := range b.jobs {
		busy[j.workerID]++
	}
	out := make([]WorkerInfo, 0, len(b.workers))
	for id, w := range b.workers {
		out = append(out, WorkerInfo{ID: id, Connected: time.Since(w.seen) <= workerGone, Ready: w.hello.Ready, Slots: w.hello.Slots,
			Busy: busy[id], Isolation: w.hello.Isolation, Trusted: w.trusted && w.hello.Limits, Seen: w.seen})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].ID < out[k].ID })
	return out
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err) // the system has no randomness: no token would be safe
	}
	return hex.EncodeToString(buf)
}
