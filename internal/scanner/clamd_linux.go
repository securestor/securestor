package scanner

import (
	"os/exec"
	"runtime"
	"syscall"
)

// runWithParent runs cmd, which ends with this server even if the server is
// killed. Linux ties that to the thread that started the program, so the
// thread must stay.
func runWithParent(cmd *exec.Cmd) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd.Run()
}
