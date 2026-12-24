//go:build !linux

package toolenv

// ProtectProcess does nothing on systems other than Linux.
func ProtectProcess() error { return nil }
