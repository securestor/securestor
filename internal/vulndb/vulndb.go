// Package vulndb keeps a vulnerability database in Postgres, shared by all API
// servers: a copy of OSV (https://osv.dev) for the package ecosystems that
// SecureStor stores. It is kept current in the background and matched against
// the packages an SBOM lists, without running a scanner.
//
// The download gate uses it to refuse known malicious packages (known.go,
// compare.go). For vulnerabilities it runs beside the scanners for now: after
// each scan its findings are compared with theirs, and change no scan result.
package vulndb

import (
	"context"
	"database/sql"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/database"
)

// DefaultSourceURL is OSV's public export.
const DefaultSourceURL = "https://storage.googleapis.com/osv-vulnerabilities"

// Ecosystems are the ones supported, by OSV name, smallest first.
var Ecosystems = []string{"NuGet", "crates.io", "RubyGems", "Maven", "Packagist", "Go", "PyPI", "npm"}

// Config is read with ConfigFromEnv:
//
//	VULNDB_ENABLED        keep the database (default: true)
//	VULNDB_SOURCE_URL     a mirror of OSV's export: https://, or a folder for
//	                      air-gapped servers (default: OSV's own)
//	VULNDB_ECOSYSTEMS     comma-separated (default: all in Ecosystems)
//	VULNDB_SYNC_INTERVAL  how often to fetch changes (default: 1h)
type Config struct {
	Enabled    bool
	SourceURL  string
	Ecosystems []string
	Interval   time.Duration
}

// ConfigFromEnv reads the settings above; lookup has the signature of
// config.GetEnvWithFallback. Invalid values keep the default.
func ConfigFromEnv(lookup func(key, fallback string) string) Config {
	c := Config{Enabled: true, SourceURL: DefaultSourceURL, Ecosystems: Ecosystems, Interval: time.Hour}
	if v, err := strconv.ParseBool(strings.TrimSpace(lookup("VULNDB_ENABLED", "true"))); err == nil {
		c.Enabled = v
	}
	if v := strings.TrimSpace(lookup("VULNDB_SOURCE_URL", "")); v != "" {
		c.SourceURL = v
	}
	var chosen []string
	for _, name := range strings.Split(lookup("VULNDB_ECOSYSTEMS", ""), ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		known := false
		for _, e := range Ecosystems {
			if strings.EqualFold(e, name) {
				chosen, known = append(chosen, e), true
			}
		}
		if !known {
			slog.Warn("unknown ecosystem in VULNDB_ECOSYSTEMS", "component", "vulndb", "ecosystem", name)
		}
	}
	if len(chosen) > 0 {
		c.Ecosystems = chosen
	}
	if v, err := time.ParseDuration(strings.TrimSpace(lookup("VULNDB_SYNC_INTERVAL", ""))); err == nil && v >= time.Minute {
		c.Interval = v
	}
	return c
}

// DB is the vulnerability database.
type DB struct {
	db     *sql.DB
	cfg    Config
	source source
	now    func() time.Time
}

// New returns the database. Run keeps it current.
func New(db *sql.DB, cfg Config) *DB {
	return &DB{db: db, cfg: cfg, source: newSource(cfg.SourceURL), now: time.Now}
}

// Enabled reports whether the database is kept.
func (d *DB) Enabled() bool { return d != nil && d.cfg.Enabled }

const (
	lockSync   int64 = 0x5EC0_0010 // one server updates at a time
	retryAfter       = 10 * time.Minute
)

// Run updates the database until ctx ends.
func (d *DB) Run(ctx context.Context) {
	if !d.Enabled() {
		return
	}
	ctx = database.WithSystemScope(ctx)
	wait := time.NewTimer(20 * time.Second) // let the server start first
	defer wait.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wait.C:
		}
		d.updateDue(ctx)
		wait.Reset(min(d.cfg.Interval, retryAfter))
	}
}

// updateDue updates the ecosystems that are due, unless another server does.
func (d *DB) updateDue(ctx context.Context) {
	conn, err := d.db.Conn(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "vulnerability database update skipped", "component", "vulndb", "error", err)
		return
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, lockSync).Scan(&got); err != nil || !got {
		return
	}
	defer func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockSync)
	}()
	for _, eco := range d.cfg.Ecosystems {
		if ctx.Err() != nil {
			return
		}
		st, err := d.state(ctx, eco)
		if err != nil {
			slog.ErrorContext(ctx, "vulnerability database state unreadable", "component", "vulndb", "error", err)
			return
		}
		every := d.cfg.Interval
		if st.failed {
			every = min(every, retryAfter)
		}
		// A little early is fine; a whole round late is not
		if d.now().Sub(st.attempt) < every-time.Minute/2 {
			continue
		}
		if err := d.Sync(ctx, eco); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "vulnerability database update failed", "component", "vulndb", "ecosystem", eco, "error", err)
		}
	}
}

// Source is one ecosystem's state.
type Source struct {
	Ecosystem   string     `json:"ecosystem"`
	Advisories  int        `json:"advisories"`
	LastSuccess *time.Time `json:"last_success_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

// Sources lists the state of every configured ecosystem.
func (d *DB) Sources(ctx context.Context) ([]Source, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT ecosystem, advisories, last_success_at, COALESCE(last_error, '') FROM vulndb_sources`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byName := map[string]Source{}
	for rows.Next() {
		var s Source
		var at sql.NullTime
		if err := rows.Scan(&s.Ecosystem, &s.Advisories, &at, &s.LastError); err != nil {
			return nil, err
		}
		if at.Valid {
			s.LastSuccess = &at.Time
		}
		byName[s.Ecosystem] = s
	}
	out := make([]Source, 0, len(d.cfg.Ecosystems))
	for _, e := range d.cfg.Ecosystems {
		s := byName[e]
		s.Ecosystem = e
		out = append(out, s)
	}
	return out, rows.Err()
}
