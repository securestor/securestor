package storage

import (
	"errors"
	"sync"
)

// ErrWritesPaused is returned for uploads and deletions while the blobs are
// being moved to another store. Deletions are queued and tried again later.
var ErrWritesPaused = errors.New("uploads are paused while the storage is being moved; try again later")

// WriteGate stops changes to the blob store and tells when the ones already
// running have ended.
type WriteGate struct {
	mu     sync.Mutex
	closed bool
	active int
}

func (g *WriteGate) enter() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return ErrWritesPaused
	}
	g.active++
	return nil
}

func (g *WriteGate) leave() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.active--
	g.mu.Unlock()
}

// Set closes or opens the gate.
func (g *WriteGate) Set(closed bool) {
	g.mu.Lock()
	g.closed = closed
	g.mu.Unlock()
}

// Closed reports whether new changes are refused.
func (g *WriteGate) Closed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed
}

// Drained reports whether the gate is closed and no change is still running.
func (g *WriteGate) Drained() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed && g.active == 0
}

// Idle reports whether no change is running.
func (g *WriteGate) Idle() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active == 0
}

// SetWriteGate makes every change to the blobs pass g. Set it before use.
func (bs *BlobStorage) SetWriteGate(g *WriteGate) { bs.gate = g }
