//go:build !unix

package storage

import "errors"

// Space is not available on this platform.
func Space(string) (total, free uint64, err error) {
	return 0, 0, errors.New("free space is not available on this platform")
}
