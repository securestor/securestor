package storagemove

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// errStopped: somebody cancelled, or another server took over.
var errStopped = errors.New("the move was stopped")

// Run does the copying until ctx ends. It runs on one server at a time; if two
// overlap, only one of them can finish, and copying twice does no harm.
func (m *Manager) Run(ctx context.Context) {
	ctx = database.WithSystemScope(ctx)
	t := time.NewTicker(m.pollEvery())
	defer t.Stop()
	for {
		if m.Store == OnDisk {
			if err := m.RunDue(ctx); err != nil && ctx.Err() == nil {
				slog.ErrorContext(ctx, "storage move failed", "component", "storage", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunDue does the work that was asked for, if any.
func (m *Manager) RunDue(ctx context.Context) error {
	c, err := load(ctx, m.DB)
	if err != nil || c == nil || (c.State != StateCopying && c.State != StateSwitching) {
		return err
	}
	slog.InfoContext(ctx, "storage move started", "component", "storage", "step", c.State, "bucket", c.Settings.Bucket)
	started := time.Now()
	var res storage.MirrorResult
	if c.State == StateCopying {
		res, err = m.pass(ctx, c, false)
	} else {
		res, err = m.switchOver(ctx, c)
	}
	if ctx.Err() != nil {
		return ctx.Err() // the next leader goes on
	}
	if errors.Is(err, errStopped) {
		slog.InfoContext(ctx, "storage move stopped", "component", "storage")
		return nil
	}
	if err != nil {
		state := StateConnected
		if c.State == StateSwitching {
			state = StateReady
		}
		if serr := m.finish(ctx, c, `state = $2, paused = false, last_error = $3`, state, m.explain(err)); serr != nil && !errors.Is(serr, errStopped) {
			err = errors.Join(err, serr)
		}
		return err
	}
	if c.State == StateCopying {
		err = m.finish(ctx, c, `state = 'ready', copied_since = $2`, started)
	} else {
		err = m.finish(ctx, c, `state = 'switched', switched_at = now()`)
	}
	if errors.Is(err, errStopped) {
		return nil
	}
	if err == nil {
		slog.InfoContext(ctx, "storage move finished", "component", "storage", "step", c.State, "files", res.Seen, "copied", res.Copied, "removed", res.Removed, "unreadable", res.Unreadable)
	}
	return err
}

// explain is what the page shows: text for people as it is, everything else
// through the store's own explanations, without addresses or keys.
func (m *Manager) explain(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Message
	}
	var local *fs.PathError
	if errors.As(err, &local) {
		return "The local storage could not be read. The server's log has the details."
	}
	return "Copying failed. " + storage.ExplainStoreError(err)
}

// finish ends the run c and does nothing if it is not the current one.
func (m *Manager) finish(ctx context.Context, c *connection, set string, args ...any) error {
	res, err := m.DB.ExecContext(ctx, `UPDATE storage_connection SET `+set+`, run_id = gen_random_uuid(), updated_at = now() WHERE run_id = $1`,
		append([]any{c.RunID}, args...)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errStopped
	}
	return m.poll(ctx)
}

// update saves something about the run c, or returns errStopped.
func (m *Manager) update(ctx context.Context, c *connection, set string, args ...any) error {
	res, err := m.DB.ExecContext(ctx, `UPDATE storage_connection SET `+set+`, updated_at = now() WHERE run_id = $1`, append([]any{c.RunID}, args...)...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errStopped
	}
	return nil
}

// pass copies everything once. final: uploads are paused, and files that were
// deleted meanwhile go from the bucket, too.
func (m *Manager) pass(ctx context.Context, c *connection, final bool) (storage.MirrorResult, error) {
	none := storage.MirrorResult{}
	if !m.seesDisk(c) {
		return none, refuse("The local storage is not the one that was connected. Is the disk mounted?")
	}
	keys, err := m.Seal.open(c.sealed)
	if err != nil {
		return none, err
	}
	store, err := join(c.Settings, keys).Open(ctx)
	if err != nil {
		return none, err
	}
	tmp, err := os.MkdirTemp("", "storage-move-")
	if err != nil {
		return none, err
	}
	defer os.RemoveAll(tmp)
	// Without a database, so that the copies do not start replication
	dst, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: tmp, DataShards: 1, ParityShards: 1, Objects: store})
	if err != nil {
		return none, err
	}
	total, err := m.Blobs.CountLocal(ctx)
	if err != nil {
		return none, fmt.Errorf("read the local storage: %w", err)
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	progress := make(chan storage.MirrorResult, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(m.pollEvery())
		defer t.Stop()
		latest := storage.MirrorResult{}
		for open := true; open; {
			select {
			case r, ok := <-progress:
				if open = ok; ok {
					latest = r
					continue
				}
			case <-t.C:
			}
			if err := m.saveProgress(ctx, c, total, latest); errors.Is(err, errStopped) {
				cancel(errStopped)
			}
		}
	}()
	res, err := storage.Mirror(ctx, m.Blobs, dst, storage.MirrorOptions{Since: c.CopiedSince, Final: final, Progress: func(r storage.MirrorResult) {
		select { // keep the latest only
		case <-progress:
		default:
		}
		progress <- r
	}})
	close(progress)
	<-done
	if cause := context.Cause(ctx); cause != nil && err == nil {
		err = cause
	}
	if err != nil {
		return res, err
	}
	examples, err := json.Marshal(append([]string{}, res.UnreadableExamples...))
	if err != nil {
		return res, err
	}
	if err := m.update(ctx, c, `unreadable = $2, unreadable_examples = $3`, res.Unreadable, examples); err != nil {
		return res, err
	}
	if res.Failed > 0 {
		return res, fmt.Errorf("%d files could not be copied: %w", res.Failed, res.LastError)
	}
	// A disk that went away looks like one without files
	if !m.seesDisk(c) {
		return res, refuse("The local storage went away while files were copied. Is the disk mounted?")
	}
	return res, nil
}

func (m *Manager) saveProgress(ctx context.Context, c *connection, total int, r storage.MirrorResult) error {
	return m.update(ctx, c, `files_total = $2, files_done = $3, files_copied = $4, bytes_copied = $5`, max(total, r.Seen), r.Seen, r.Copied, r.Bytes)
}

func (m *Manager) switchOver(ctx context.Context, c *connection) (storage.MirrorResult, error) {
	none := storage.MirrorResult{}
	if !c.Paused {
		// Most of what is new, while uploads still work
		started := time.Now()
		if _, err := m.pass(ctx, c, false); err != nil {
			return none, err
		}
		servers, err := m.servers(ctx)
		if err != nil {
			return none, err
		}
		if err := silent(servers); err != nil {
			return none, err
		}
		c.CopiedSince = started
		if err := m.update(ctx, c, `paused = true, copied_since = $2`, started); err != nil {
			return none, err
		}
		if err := m.poll(ctx); err != nil {
			return none, err
		}
	}
	if err := m.waitForServers(ctx, c); err != nil {
		return none, err
	}
	res, err := m.pass(ctx, c, true)
	if err != nil {
		return res, err
	}
	if res.Unreadable > c.UnreadableAccepted {
		return res, refuse("%d damaged files cannot be copied, more than before. Check the list, then switch again.", res.Unreadable)
	}
	// Still all paused, also those that started meanwhile
	servers, err := m.servers(ctx)
	if err != nil {
		return res, err
	}
	if err := unfit(servers); err != nil {
		return res, err
	}
	if s := stillWriting(servers); s != "" {
		return res, refuse("Server %s took uploads during the last copy. Try the switch again.", s)
	}
	return res, nil
}

func stillWriting(servers []Server) string {
	for _, s := range servers {
		if !s.Paused {
			return s.Hostname
		}
	}
	return ""
}

func (m *Manager) waitForServers(ctx context.Context, c *connection) error {
	until := time.Now().Add(m.pauseLimit())
	for {
		servers, err := m.servers(ctx)
		if err != nil {
			return err
		}
		busy := stillWriting(servers)
		// A server that has just started has not reported yet; give it time
		bad := unfit(servers)
		if busy == "" && bad == nil && len(servers) > 0 {
			return nil
		}
		// Do not keep uploads paused for a server that is probably gone
		if err := silent(servers); err != nil {
			return err
		}
		if time.Now().After(until) {
			if bad != nil {
				return bad
			}
			return refuse("An upload on server %s did not finish in time. Try again when less is going on.", busy)
		}
		if err := m.update(ctx, c, `paused = true`); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(m.pollEvery(), time.Second)):
		}
	}
}
