//go:build !linux

package scanner

import "os/exec"

func runWithParent(cmd *exec.Cmd) error { return cmd.Run() }
