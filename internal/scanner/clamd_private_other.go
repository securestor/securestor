//go:build !linux

package scanner

import (
	"errors"
	"net"
	"os"
)

var errNoPrivateClamd = errors.New("a private clamd needs Linux")

func openPath(string) (*os.File, error) { return nil, errNoPrivateClamd }

func sendFile(*net.UnixConn, *os.File) error { return errNoPrivateClamd }
