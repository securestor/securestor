package toolenv

import "syscall"

// ProtectProcess stops other processes of the same user, such as the scanners
// this server starts, from reading the server's memory and environment through
// /proc or ptrace. It also turns off core dumps, which would hold the same
// secrets. Programs started afterwards are not affected.
func ProtectProcess() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
