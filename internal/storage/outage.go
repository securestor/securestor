package storage

import (
	"context"
	"errors"
	"sync/atomic"
)

// ErrUnavailable is wrapped by errors about storage that cannot be used now.
var ErrUnavailable = errors.New("the storage does not answer")

type outageKey struct{}

// WithOutageNote returns a context in which NoteOutage leaves a note, and a
// function that says whether it did. A handler deep down knows only that it
// failed; the server can then still tell the client to try again later.
func WithOutageNote(ctx context.Context) (context.Context, func() bool) {
	noted := &atomic.Bool{}
	return context.WithValue(ctx, outageKey{}, noted), noted.Load
}

// OutageNoted reports whether NoteOutage left a note in ctx.
func OutageNoted(ctx context.Context) bool {
	noted, ok := ctx.Value(outageKey{}).(*atomic.Bool)
	return ok && noted.Load()
}

// NoteOutage leaves a note if err means that a store does not answer.
func NoteOutage(ctx context.Context, err error) {
	if err == nil {
		return
	}
	if noted, ok := ctx.Value(outageKey{}).(*atomic.Bool); ok && (errors.Is(err, ErrUnavailable) || StoreUnavailable(err)) {
		noted.Store(true)
	}
}
