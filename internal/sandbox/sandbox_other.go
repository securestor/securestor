//go:build !linux || !(amd64 || arm64)

package sandbox

import "errors"

// Supported reports why the sandbox cannot be used, or nil.
func Supported() error { return errors.New("the sandbox needs Linux on amd64 or arm64") }

// AdoptOrphans needs Linux too.
func AdoptOrphans() error { return Supported() }

func run(Policy, string, []string, []string) error { return Supported() }
