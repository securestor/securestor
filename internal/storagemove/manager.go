package storagemove

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// Where a server keeps artifacts (storage_servers.store).
const (
	OnDisk        = "disk"
	OnObjectStore = "object_store" // the connected one
	BySettings    = "settings"     // BLOB_ settings
)

// ownerKey names the installation that uses a bucket.
const ownerKey = "securestor-installation.json"

// Manager runs in every API server. It pauses the server's uploads when a move
// needs it; Run, on one server at a time, does the copying.
type Manager struct {
	DB     *sql.DB
	NodeID uuid.UUID
	Blobs  *storage.BlobStorage
	Gate   *storage.WriteGate // of Blobs
	Seal   Sealer
	// Dir is the folder of the local storage.
	Dir string
	// Store is where this server keeps artifacts.
	Store string

	// Intervals; zero: the defaults.
	PollEvery, StaleAfter, ServerGone, PauseLimit time.Duration

	mu       sync.Mutex
	current  *connection
	lastPoll time.Time
	stopped  chan struct{}
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

func (m *Manager) pollEvery() time.Duration { return or(m.PollEvery, 3*time.Second) }

// serverGone is after how long a silent server counts as stopped. It closes
// its own gate much earlier (staleAfter).
func (m *Manager) serverGone() time.Duration { return or(m.ServerGone, 2*time.Minute) }
func (m *Manager) staleAfter() time.Duration { return or(m.StaleAfter, 20*time.Second) }
func (m *Manager) pauseLimit() time.Duration { return or(m.PauseLimit, 15*time.Minute) }

func (m *Manager) marker(id uuid.UUID) string {
	return filepath.Join(m.Dir, ".storage-move-"+id.String())
}

func (m *Manager) seesDisk(c *connection) bool {
	if m.Store != OnDisk || c == nil {
		return false
	}
	_, err := os.Stat(m.marker(c.ID))
	return err == nil
}

// Paused reports whether this server refuses uploads because of a move.
func (m *Manager) Paused() bool { return m != nil && m.Gate.Closed() }

// Start reads the state before the server takes requests, then keeps up with
// it until ctx ends.
func (m *Manager) Start(ctx context.Context) error {
	if err := m.poll(ctx); err != nil {
		return err
	}
	// Servers that ended without saying so
	if _, err := m.DB.ExecContext(database.WithSystemScope(ctx), `DELETE FROM storage_servers WHERE seen_at < now() - interval '1 day'`); err != nil {
		slog.WarnContext(ctx, "old storage servers could not be removed", "component", "storage", "error", err)
	}
	m.stopped = make(chan struct{})
	go func() {
		defer close(m.stopped)
		t := time.NewTicker(m.pollEvery())
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				if m.Gate.Idle() { // otherwise a move waits until it is surely gone
					bye, cancel := context.WithTimeout(database.WithSystemScope(context.Background()), 3*time.Second)
					_, _ = m.DB.ExecContext(bye, `DELETE FROM storage_servers WHERE node_id = $1`, m.NodeID)
					cancel()
				}
				return
			case <-t.C:
				if err := m.poll(ctx); err != nil && ctx.Err() == nil {
					slog.WarnContext(ctx, "storage state could not be read", "component", "storage", "error", err)
				}
			}
		}
	}()
	return nil
}

// Wait returns when the server has been taken off the list after Start's
// context has ended.
func (m *Manager) Wait() {
	if m.stopped != nil {
		<-m.stopped
	}
}

// poll registers this server first and reads the state afterwards. The switch
// sets the state first and reads the servers afterwards. So either the switch
// sees this server, or this server sees the switch.
func (m *Manager) poll(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(database.WithSystemScope(ctx), 5*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.register(ctx, m.current)
	var c *connection
	if err == nil {
		c, err = load(ctx, m.DB)
	}
	if err != nil {
		// A move may have gone on without this server
		if m.Store == OnDisk && m.current != nil && time.Since(m.lastPoll) > m.staleAfter() {
			m.Gate.Set(true)
		}
		return err
	}
	changed := (c == nil) != (m.current == nil) || c != nil && c.ID != m.current.ID
	m.current, m.lastPoll = c, time.Now()
	closed := m.Store == OnDisk && c != nil && (c.State == StateSwitched || c.State == StateSwitching && c.Paused)
	if closed != m.Gate.Closed() {
		m.Gate.Set(closed)
		changed = true
		slog.InfoContext(ctx, "uploads and deletions "+map[bool]string{true: "paused for the storage move", false: "resumed"}[closed], "component", "storage")
	}
	if changed {
		return m.register(ctx, c)
	}
	return nil
}

func (m *Manager) register(ctx context.Context, c *connection) error {
	host, _ := os.Hostname()
	_, err := m.DB.ExecContext(ctx, `INSERT INTO storage_servers (node_id, hostname, store, sees_disk, paused) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (node_id) DO UPDATE SET hostname = $2, store = $3, sees_disk = $4, paused = $5, seen_at = now()`,
		m.NodeID, host, m.Store, m.seesDisk(c), m.Gate.Drained())
	return err
}

// Server is an API server as the move sees it.
type Server struct {
	ID       uuid.UUID `json:"id"`
	Hostname string    `json:"hostname"`
	Store    string    `json:"store"` // empty: too old to take part
	SeesDisk bool      `json:"sees_disk"`
	Paused   bool      `json:"paused"`
	Silent   bool      `json:"silent"` // has not reported lately, but may still run
}

// servers lists the servers that may be running: those that reported here and
// those on the platform's list, where servers of an older version are, too.
func (m *Manager) servers(ctx context.Context) ([]Server, error) {
	rows, err := m.DB.QueryContext(database.WithSystemScope(ctx), `
		SELECT COALESCE(s.node_id, n.node_id), COALESCE(s.hostname, n.hostname), COALESCE(s.store, ''), COALESCE(s.sees_disk, false), COALESCE(s.paused, false),
			COALESCE(s.seen_at < now() - $2 * interval '1 second', false)
		FROM (SELECT * FROM storage_servers WHERE seen_at > now() - $1 * interval '1 second') s
		FULL JOIN (SELECT * FROM cluster_nodes WHERE last_heartbeat > now() - $1 * interval '1 second') n ON n.node_id = s.node_id
		ORDER BY 2, 1`, m.serverGone().Seconds(), (5 * m.pollEvery()).Seconds())
	if err != nil {
		return nil, fmt.Errorf("list the servers: %w", err)
	}
	defer rows.Close()
	out := []Server{}
	for rows.Next() {
		var s Server
		if err := rows.Scan(&s.ID, &s.Hostname, &s.Store, &s.SeesDisk, &s.Paused, &s.Silent); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// silent refuses to pause uploads when they would wait for a server that is
// probably gone.
func silent(servers []Server) error {
	for _, s := range servers {
		if s.Silent {
			return refuse("Server %s has not answered for some seconds. If it was stopped, try again in two minutes; otherwise check it first.", s.Hostname)
		}
	}
	return nil
}

// unfit returns why the servers cannot take part in a move.
func unfit(servers []Server) error {
	for _, s := range servers {
		switch {
		case s.Store == "":
			return refuse("Server %s does not take part: it runs an older version, or has just started. Update it, or wait two minutes if you stopped it.", s.Hostname)
		case s.Store != OnDisk:
			return refuse("Server %s stores artifacts elsewhere. All servers must use the same local storage.", s.Hostname)
		case !s.SeesDisk:
			return refuse("Server %s does not see the same local storage as the server that saved this connection. If it has just started, try again in a few seconds; otherwise its files would be missing after the switch.", s.Hostname)
		}
	}
	return nil
}

// Status is the state of the connection for the Storage page.
type Status struct {
	State              string     `json:"state"`
	Settings           Settings   `json:"settings"`
	Keys               bool       `json:"keys"` // saved credentials, rather than the server's identity
	Paused             bool       `json:"paused"`
	FilesTotal         int64      `json:"files_total"`
	FilesDone          int64      `json:"files_done"`
	FilesCopied        int64      `json:"files_copied"`
	BytesCopied        int64      `json:"bytes_copied"`
	Unreadable         int        `json:"unreadable"`
	UnreadableExamples []string   `json:"unreadable_examples,omitempty"`
	Error              string     `json:"error,omitempty"`
	CreatedBy          string     `json:"created_by,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	SwitchedAt         *time.Time `json:"switched_at,omitempty"`
	Servers            []Server   `json:"servers"`
}

// Status returns the connection, or nil.
func (m *Manager) Status(ctx context.Context) (*Status, error) {
	c, err := load(ctx, m.DB)
	if err != nil || c == nil {
		return nil, err
	}
	servers, err := m.servers(ctx)
	if err != nil {
		return nil, err
	}
	return &Status{State: c.State, Settings: c.Settings, Keys: c.sealed != "", Paused: c.Paused, FilesTotal: c.Total, FilesDone: c.Done, FilesCopied: c.Copied,
		BytesCopied: c.Bytes, Unreadable: c.Unreadable, UnreadableExamples: c.UnreadableExamples, Error: c.LastError, CreatedBy: c.CreatedBy,
		CreatedAt: c.CreatedAt, SwitchedAt: c.SwitchedAt, Servers: servers}, nil
}

// CanSaveKeys reports whether credentials can be kept safely.
func (m *Manager) CanSaveKeys() bool { return m.Seal.KMS != nil }

// Check tests the connected store with its saved credentials.
func (m *Manager) Check(ctx context.Context) (*storage.CheckResult, error) {
	c, err := load(ctx, m.DB)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, refuse("No object store is connected.")
	}
	k, err := m.Seal.open(c.sealed)
	if err != nil {
		return nil, err
	}
	return join(c.Settings, k).Run(ctx)
}

func (m *Manager) onDisk() error {
	switch m.Store {
	case BySettings:
		return refuse("The storage is set with the BLOB_ settings of the server, so it cannot be changed here.")
	case OnObjectStore:
		return refuse("Artifacts are in an object store already.")
	}
	return nil
}

// Connect tests and saves an object store. A failed test is in the result, and
// nothing is saved then.
func (m *Manager) Connect(ctx context.Context, in storage.ObjectStoreCheck, by string) (*storage.CheckResult, error) {
	if err := m.onDisk(); err != nil {
		return nil, err
	}
	if c, err := load(ctx, m.DB); err != nil {
		return nil, err
	} else if c != nil {
		return nil, refuse("An object store is connected already. Disconnect it first.")
	}
	settings, keys := split(in)
	sealed, err := m.Seal.seal(keys)
	if err != nil {
		return nil, err
	}
	res, err := in.Run(ctx)
	if err != nil {
		return nil, refuse("Check the settings: %v", err)
	}
	if !res.OK {
		return res, nil
	}
	if err := m.claim(ctx, join(settings, keys)); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(settings)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	if err := os.WriteFile(m.marker(id), []byte("The Storage page uses this file to recognise this disk.\n"), 0o600); err != nil {
		return nil, fmt.Errorf("mark the local storage: %w", err)
	}
	out, err := m.DB.ExecContext(database.WithSystemScope(ctx), `INSERT INTO storage_connection (connection_id, settings, secrets, state, run_id, created_by)
		VALUES ($1, $2, $3, 'connected', gen_random_uuid(), $4) ON CONFLICT DO NOTHING`, id, raw, sealed, by)
	n := int64(0)
	if err == nil {
		n, err = out.RowsAffected()
	}
	if err != nil || n == 0 {
		os.Remove(m.marker(id))
		if err == nil {
			err = refuse("An object store is connected already. Disconnect it first.")
		}
		return nil, err
	}
	return res, m.poll(ctx)
}

// claim makes sure that the bucket is not in use by another installation, and
// marks it as used by this one.
func (m *Manager) claim(ctx context.Context, in storage.ObjectStoreCheck) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var installation string
	if err := m.DB.QueryRowContext(database.WithSystemScope(ctx), `SELECT installation_id FROM storage_installation`).Scan(&installation); err != nil {
		return fmt.Errorf("read the installation's ID: %w", err)
	}
	store, err := in.Open(ctx)
	if err != nil {
		return err
	}
	var owner struct {
		InstallationID string `json:"installation_id"`
	}
	rc, err := store.Get(ctx, ownerKey, 0, -1)
	switch {
	case err == nil:
		err = json.NewDecoder(io.LimitReader(rc, 4<<10)).Decode(&owner)
		rc.Close()
		if err != nil || owner.InstallationID != installation {
			return refuse("Another SecureStor installation uses this bucket and prefix. Choose another one.")
		}
		return nil
	case !errors.Is(err, storage.ErrObjectNotFound):
		return fmt.Errorf("read %s: %w", ownerKey, err)
	}
	found := errors.New("found")
	err = store.List(ctx, "blobs/", func(string, int64) error { return found })
	if errors.Is(err, found) {
		return refuse("There are SecureStor files in this bucket and prefix already. Choose an empty one.")
	}
	if err != nil {
		return fmt.Errorf("list the bucket: %w", err)
	}
	owner.InstallationID = installation
	raw, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	return store.Put(ctx, ownerKey, strings.NewReader(string(raw)))
}

// SetCredentials replaces the credentials of the connected store, for example
// after a key was renewed. Servers that use the store need a restart.
func (m *Manager) SetCredentials(ctx context.Context, in storage.ObjectStoreCheck) (*storage.CheckResult, error) {
	c, err := load(ctx, m.DB)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, refuse("No object store is connected.")
	}
	if c.State == StateCopying || c.State == StateSwitching {
		return nil, refuse("The credentials cannot be changed while files are copied.")
	}
	_, keys := split(in)
	if c.Settings.Backend == "azure" && c.Settings.AccountURL == "" && keys.ConnectionString == "" {
		return nil, refuse("Enter the connection string.")
	}
	sealed, err := m.Seal.seal(keys)
	if err != nil {
		return nil, err
	}
	next := join(c.Settings, keys)
	res, err := next.Run(ctx)
	if err != nil {
		return nil, refuse("Check the settings: %v", err)
	}
	if !res.OK {
		return res, nil
	}
	// An Azure connection string can name another account
	if err := m.claimed(ctx, next); err != nil {
		return nil, err
	}
	return res, m.change(ctx, c, c.State, `secrets = $3, last_error = ''`, sealed)
}

func (m *Manager) claimed(ctx context.Context, in storage.ObjectStoreCheck) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, err := in.Open(ctx)
	if err != nil {
		return err
	}
	if _, err := store.Size(ctx, ownerKey); errors.Is(err, storage.ErrObjectNotFound) {
		return refuse("This is not the storage that is connected: its marker %s is missing.", ownerKey)
	} else if err != nil {
		return fmt.Errorf("read %s: %w", ownerKey, err)
	}
	return nil
}

// change moves the connection on, unless it has changed since c was read.
func (m *Manager) change(ctx context.Context, c *connection, state, set string, args ...any) error {
	if set != "" {
		set = ", " + set
	}
	res, err := m.DB.ExecContext(database.WithSystemScope(ctx), `UPDATE storage_connection SET state = $2, run_id = gen_random_uuid(), updated_at = now()`+set+
		` WHERE run_id = $1`, append([]any{c.RunID, state}, args...)...)
	if err != nil {
		return fmt.Errorf("save the storage connection: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return refuse("The connection has just changed. Reload the page and try again.")
	}
	return m.poll(ctx)
}

// Copy starts copying the artifacts. Uploads go on.
func (m *Manager) Copy(ctx context.Context) error {
	c, err := m.in(ctx, StateConnected, StateReady)
	if err != nil {
		return err
	}
	servers, err := m.servers(ctx)
	if err != nil {
		return err
	}
	if err := unfit(servers); err != nil {
		return err
	}
	return m.change(ctx, c, StateCopying, `paused = false, last_error = '', files_total = 0, files_done = 0, files_copied = 0, bytes_copied = 0`)
}

// Switch starts the switch to the connected store. acceptUnreadable is the
// number of damaged files that the caller has been told will not be copied.
func (m *Manager) Switch(ctx context.Context, acceptUnreadable int) error {
	c, err := m.in(ctx, StateReady)
	if err != nil {
		return err
	}
	if c.Unreadable > acceptUnreadable {
		return refuse("%d damaged files cannot be copied. Confirm that you want to switch without them.", c.Unreadable)
	}
	servers, err := m.servers(ctx)
	if err != nil {
		return err
	}
	if err := unfit(servers); err != nil {
		return err
	}
	if err := silent(servers); err != nil {
		return err
	}
	return m.change(ctx, c, StateSwitching, `paused = false, last_error = '', unreadable_accepted = $3, files_total = 0, files_done = 0, files_copied = 0, bytes_copied = 0`, acceptUnreadable)
}

// Cancel stops copying, or a switch that has not finished.
func (m *Manager) Cancel(ctx context.Context) error {
	c, err := m.in(ctx, StateCopying, StateSwitching)
	if err != nil {
		return err
	}
	state := StateConnected
	if c.State == StateSwitching {
		state = StateReady
	}
	return m.change(ctx, c, state, `paused = false, last_error = ''`)
}

// Disconnect forgets the store. The copies in it stay.
func (m *Manager) Disconnect(ctx context.Context) error {
	c, err := m.in(ctx, StateConnected, StateReady)
	if err != nil {
		return err
	}
	res, err := m.DB.ExecContext(database.WithSystemScope(ctx), `DELETE FROM storage_connection WHERE run_id = $1`, c.RunID)
	if err != nil {
		return fmt.Errorf("disconnect the storage: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return refuse("The connection has just changed. Reload the page and try again.")
	}
	os.Remove(m.marker(c.ID))
	return m.poll(ctx)
}

// in returns the connection if it is in one of the states.
func (m *Manager) in(ctx context.Context, states ...string) (*connection, error) {
	if err := m.onDisk(); err != nil {
		return nil, err
	}
	c, err := load(ctx, m.DB)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, refuse("No object store is connected.")
	}
	for _, s := range states {
		if c.State == s {
			return c, nil
		}
	}
	return nil, refuse("%s", map[string]string{
		StateConnected: "Copy the files first.",
		StateCopying:   "Files are being copied. Wait until that has finished, or cancel it.",
		StateReady:     "Nothing is running.",
		StateSwitching: "The switch is running. Wait until it has finished, or cancel it.",
		StateSwitched:  "The switch is done. Restart the servers to use the connected storage.",
	}[c.State])
}
