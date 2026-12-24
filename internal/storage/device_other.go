//go:build !unix

package storage

// deviceID is not available on this platform; every path counts as its own device.
func deviceID(string) (uint64, bool) { return 0, false }
