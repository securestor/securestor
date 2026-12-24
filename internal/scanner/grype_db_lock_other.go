//go:build !unix

package scanner

import "context"

// lockGrypeDBDir locks nothing where flock is unavailable.
func lockGrypeDBDir(context.Context, string) (func(), error) { return func() {}, nil }
