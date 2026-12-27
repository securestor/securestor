//go:build unix

package agent

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/toolenv"
)

// GuardJobCommand is the first argument that makes the program guard one job.
const GuardJobCommand = "guard-job"

// GuardJob starts this program again with args[1:], which run a job, and adopts
// whatever that process and its scanners leave behind. When the job's process
// ends, or on SIGTERM, it ends them all, and then itself. So nothing of a job
// keeps running when its process is killed, as when memory runs out: the
// guard uses next to none, and it is not in the job's sandbox, so neither the
// kernel nor a scanner ends it first. args[0] is the number of open files to
// hand on, from file descriptor 3.
func GuardJob(args []string) error {
	if len(args) < 2 {
		return errors.New("usage: " + GuardJobCommand + " <files> <arguments>")
	}
	extra, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	if err := toolenv.ProtectProcess(); err != nil {
		return err
	}
	if err := sandbox.AdoptOrphans(); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	files := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	for i := range extra {
		files = append(files, os.NewFile(uintptr(resultFD+i), "job"))
	}
	job, err := os.StartProcess(self, append([]string{self}, args[1:]...), &os.ProcAttr{Files: files})
	if err != nil {
		return err
	}
	// The supervisor sees the job's end by its result pipe, and the job that of
	// its input: only the job may hold them.
	files[0].Close()
	for _, f := range files[3:] {
		f.Close()
	}

	var once sync.Once
	end := func() {
		once.Do(func() {
			go func() {
				for { // until the loop below ends the process
					for _, pid := range descendants(os.Getpid()) {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
		})
	}
	go func() { <-stop; end() }()

	var status syscall.WaitStatus
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		switch {
		case errors.Is(err, syscall.EINTR):
		case errors.Is(err, syscall.ECHILD): // nothing is left
			if status.Signaled() {
				return fmt.Errorf("the job's process was ended by a signal: %s", status.Signal())
			}
			os.Exit(status.ExitStatus())
		case err != nil:
			return err
		case pid == job.Pid:
			status = ws
			end()
		}
	}
}
