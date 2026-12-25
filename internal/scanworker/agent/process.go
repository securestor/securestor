//go:build unix

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/scanner"
)

const maxResultBytes = 48 << 20

// runSandboxed runs a job in a process of its own and returns its result.
// files are in scratch/in. An error means that ctx ended first.
func (c *Config) runSandboxed(ctx context.Context, job *scanner.Job, scratch string, files []string, timeout time.Duration) (*scanner.JobResult, error) {
	fail := func(format string, args ...any) (*scanner.JobResult, error) {
		return &scanner.JobResult{Error: fmt.Sprintf(format, args...)}, nil
	}
	tmp := filepath.Join(scratch, "tmp")
	if err := os.MkdirAll(filepath.Join(tmp, "home"), 0o700); err != nil {
		return fail("prepare the job: %v", err)
	}
	policy := c.jobPolicy(scratch)
	var clamd *os.File
	if job.Kind == scanner.JobMalware { // no other job can reach clamd
		if clamd = scanner.PrivateClamd(ctx); clamd != nil {
			defer clamd.Close()
		}
	}
	spec, err := json.Marshal(jobSpec{Job: job, Clamd: clamd != nil, Files: files, Input: filepath.Join(scratch, "in"), Tmp: tmp, Read: policy.Read,
		Limit: policy.Files, Timeout: timeout, Grype: scanner.CurrentGrypeDB()})
	if err != nil {
		return fail("prepare the job: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		return fail("prepare the job: %v", err)
	}
	argv, err := sandbox.Wrap(policy, []string{self, RunJobCommand})
	if err != nil {
		return fail("prepare the job: %v", err)
	}
	resultOut, resultIn, err := os.Pipe()
	if err != nil {
		return fail("prepare the job: %v", err)
	}
	defer resultOut.Close()

	var log tail
	cmd := exec.Command(self)
	cmd.Dir = tmp
	cmd.Env = scannerEnv(c.scanData(tmp))
	cmd.Stdin = bytes.NewReader(spec)
	cmd.Stdout, cmd.Stderr = &log, &log
	cmd.ExtraFiles = []*os.File{resultIn}
	if clamd != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, clamd)
	}
	cmd.Args = append([]string{self, GuardJobCommand, strconv.Itoa(len(cmd.ExtraFiles))}, argv...)
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Start()
	resultIn.Close()
	if err != nil {
		return fail("start the job: %v", err)
	}

	type outcome struct {
		data []byte
		err  error
	}
	got := make(chan outcome, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(resultOut, maxResultBytes+1))
		got <- outcome{data, err}
	}()
	var out outcome
	select {
	case out = <-got:
	case <-ctx.Done():
	}
	waitErr := endJob(cmd)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(out.data) > maxResultBytes {
		return fail("the result is larger than %d MiB", maxResultBytes>>20)
	}
	var res scanner.JobResult
	if out.err != nil || json.Unmarshal(out.data, &res) != nil {
		if len(out.data) == 0 {
			return fail("the scan's process ended before it had a result (%v). It may have run out of memory. %s", waitErr, log.String())
		}
		return fail("the scan's process sent an unreadable result")
	}
	return &res, nil
}

// endJob has the job's guard end everything of the job, and waits for it.
func endJob(cmd *exec.Cmd) error {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		return err
	case <-time.After(guardPatience):
		killTree(cmd.Process.Pid)
		return <-ended
	}
}

// guardPatience is how long a guard has to end its job.
const guardPatience = 10 * time.Second

// killTree ends a process and everything it started. The process adopts its
// orphans (GuardJob), so none escapes by detaching.
func killTree(pid int) {
	_ = syscall.Kill(pid, syscall.SIGSTOP) // starts nothing more
	for range 100 {
		children := descendants(pid)
		if len(children) == 0 {
			break
		}
		for _, child := range children {
			_ = syscall.Kill(child, syscall.SIGKILL)
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// descendants lists the running processes below pid.
func descendants(pid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	for _, e := range entries {
		id, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// "pid (name) state ppid ...", and the name can contain anything
		_, rest, _ := strings.Cut(string(data[bytes.LastIndexByte(data, ')')+1:]), " ")
		fields := strings.Fields(rest)
		if len(fields) < 2 || fields[0] == "Z" {
			continue
		}
		if parent, err := strconv.Atoi(fields[1]); err == nil {
			children[parent] = append(children[parent], id)
		}
	}
	var out []int
	for next := []int{pid}; len(next) > 0; next = next[1:] {
		out = append(out, children[next[0]]...)
		next = append(next, children[next[0]]...)
	}
	return out
}

// tail keeps the end of what a process printed.
type tail struct{ buf []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = append([]byte(nil), t.buf[len(t.buf)-2048:]...)
	}
	return len(p), nil
}

func (t *tail) String() string {
	lines := strings.Split(strings.TrimSpace(string(t.buf)), "\n")
	return strings.ToValidUTF8(lines[len(lines)-1], "")
}

var errStopped = errors.New("the worker is stopping")
