package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/toolenv"
)

// KeyWrapper wraps per-part data keys: the platform KMS (local file, AWS KMS).
type KeyWrapper interface {
	Encrypt(keyID string, plaintext []byte) ([]byte, error)
	Decrypt(keyID string, ciphertext []byte) ([]byte, error)
}

// Root is a directory of the blob store, archived under Name.
type Root struct {
	Name string
	Path string
}

// Config describes what to back up and where.
type Config struct {
	// DatabaseURL is a postgres:// URL of a role that can read every row:
	// the schema owner or a BYPASSRLS role (pg_dump refuses to dump a table
	// that row-level security would filter). Empty skips the database.
	DatabaseURL string
	// Roots are the blob store directories. Empty skips blobs.
	Roots []Root
	// Exclude lists paths inside Roots that are not archived (the backup
	// directory itself, the local KMS master key).
	Exclude []string
	// Dir holds one directory per backup.
	Dir   string
	KMS   KeyWrapper
	KEKID string
	// Retention deletes completed backups older than this, always keeping
	// the newest KeepMin. Zero keeps everything.
	Retention time.Duration
	KeepMin   int
	// PgDump and PgRestore default to the binaries on PATH.
	PgDump    string
	PgRestore string
}

// Part is one encrypted file of a backup.
type Part struct {
	Name       string `json:"name"` // "database" or "blobs"
	File       string `json:"file"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"` // of the encrypted file
	KEKID      string `json:"kek_id"`
	WrappedKey string `json:"wrapped_key"`
	Files      int    `json:"files,omitempty"` // blobs: archived files
}

// Manifest describes a completed backup. It is written last, so a backup
// directory without one is incomplete and ignored.
type Manifest struct {
	ID          uuid.UUID `json:"id"`
	Format      int       `json:"format"`
	CreatedAt   time.Time `json:"created_at"`
	CompletedAt time.Time `json:"completed_at"`
	Host        string    `json:"host,omitempty"`
	Parts       []Part    `json:"parts"`
	dir         string
}

// Size is the total encrypted size.
func (m *Manifest) Size() int64 {
	var n int64
	for _, p := range m.Parts {
		n += p.Size
	}
	return n
}

// Engine creates, verifies and restores backups.
type Engine struct {
	cfg Config
}

// New checks cfg and returns an engine.
func New(cfg Config) (*Engine, error) {
	if cfg.Dir == "" {
		return nil, errors.New("backup: Dir is required")
	}
	if cfg.KMS == nil || cfg.KEKID == "" {
		return nil, errors.New("backup: a KMS and key ID are required: backups are always encrypted")
	}
	if cfg.DatabaseURL != "" {
		if _, err := pgEnv(cfg.DatabaseURL); err != nil {
			return nil, err
		}
	}
	if cfg.PgDump == "" {
		cfg.PgDump = "pg_dump"
	}
	if cfg.PgRestore == "" {
		cfg.PgRestore = "pg_restore"
	}
	if cfg.KeepMin <= 0 {
		cfg.KeepMin = 3
	}
	for i, r := range cfg.Roots {
		abs, err := filepath.Abs(r.Path)
		if err != nil {
			return nil, err
		}
		if r.Name == "" || strings.ContainsAny(r.Name, `/\`) {
			return nil, fmt.Errorf("backup: invalid root name %q", r.Name)
		}
		cfg.Roots[i].Path = abs
	}
	for i, p := range cfg.Exclude {
		if abs, err := filepath.Abs(p); err == nil {
			cfg.Exclude[i] = abs
		}
	}
	if abs, err := filepath.Abs(cfg.Dir); err == nil {
		cfg.Dir = abs
		cfg.Exclude = append(cfg.Exclude, abs)
	}
	return &Engine{cfg: cfg}, nil
}

// Create makes a backup: the database first, then the blobs, so every blob
// the dumped rows refer to is in the archive (blobs are written before the
// rows that point at them).
func (e *Engine) Create(ctx context.Context) (*Manifest, error) {
	if e.cfg.DatabaseURL == "" && len(e.cfg.Roots) == 0 {
		return nil, errors.New("backup: nothing to back up")
	}
	m := &Manifest{ID: uuid.New(), Format: formatV1, CreatedAt: time.Now().UTC()}
	m.Host, _ = os.Hostname()
	name := m.CreatedAt.Format("20060102T150405Z") + "_" + m.ID.String()
	if err := os.MkdirAll(e.cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	work := filepath.Join(e.cfg.Dir, ".partial-"+name)
	if err := os.Mkdir(work, 0o700); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(work)
		}
	}()

	if e.cfg.DatabaseURL != "" {
		p, err := e.writePart(ctx, work, m.ID, "database", "database.pgdump.enc", e.dumpDatabase)
		if err != nil {
			return nil, fmt.Errorf("backup: database: %w", err)
		}
		m.Parts = append(m.Parts, *p)
	}
	if len(e.cfg.Roots) > 0 {
		var files int
		p, err := e.writePart(ctx, work, m.ID, "blobs", "blobs.tar.enc", func(ctx context.Context, w io.Writer) error {
			n, err := e.archiveBlobs(ctx, w)
			files = n
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("backup: blobs: %w", err)
		}
		p.Files = files
		m.Parts = append(m.Parts, *p)
	}

	m.CompletedAt = time.Now().UTC()
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := writeFileSync(filepath.Join(work, "manifest.json"), data); err != nil {
		return nil, err
	}
	final := filepath.Join(e.cfg.Dir, name)
	if err := os.Rename(work, final); err != nil {
		return nil, err
	}
	ok = true
	m.dir = final
	slog.InfoContext(ctx, "backup completed", "component", "backup", "backup_id", m.ID, "bytes", m.Size(), "duration", m.CompletedAt.Sub(m.CreatedAt).Round(time.Second).String())
	if err := e.Prune(); err != nil {
		slog.WarnContext(ctx, "pruning old backups failed", "component", "backup", "error", err)
	}
	return m, nil
}

func (e *Engine) writePart(ctx context.Context, dir string, id uuid.UUID, name, file string, fill func(context.Context, io.Writer) error) (*Part, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer zero(dek)
	wrapped, err := e.cfg.KMS.Encrypt(e.cfg.KEKID, dek)
	if err != nil {
		return nil, fmt.Errorf("wrap data key: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, file), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	cw := &countWriter{w: io.MultiWriter(f, h)}
	enc, err := NewEncrypter(cw, dek, partLabel(id, name))
	if err != nil {
		return nil, err
	}
	if err := fill(ctx, enc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	return &Part{
		Name: name, File: file, Size: cw.n, SHA256: hex.EncodeToString(h.Sum(nil)),
		KEKID: e.cfg.KEKID, WrappedKey: base64.StdEncoding.EncodeToString(wrapped),
	}, nil
}

func partLabel(id uuid.UUID, name string) string { return id.String() + "/" + name }

func (e *Engine) dumpDatabase(ctx context.Context, w io.Writer) error {
	env, _ := pgEnv(e.cfg.DatabaseURL)
	// Custom format: compressed, and pg_restore can pick objects and run in parallel
	cmd := exec.CommandContext(ctx, e.cfg.PgDump, "--format=custom", "--no-password")
	cmd.Env = toolenv.For("postgres", env...)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", e.cfg.PgDump, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (e *Engine) excluded(path string) bool {
	for _, x := range e.cfg.Exclude {
		if path == x || strings.HasPrefix(path, x+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func (e *Engine) archiveBlobs(ctx context.Context, w io.Writer) (int, error) {
	tw := tar.NewWriter(w)
	files := 0
	for _, root := range e.cfg.Roots {
		err := filepath.WalkDir(root.Path, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil // removed while walking
				}
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e.excluded(path) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil // directories are implied; links and devices are not archived
			}
			rel, err := filepath.Rel(root.Path, path)
			if err != nil {
				return err
			}
			f, err := os.Open(path)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				return err
			}
			hdr := &tar.Header{
				Typeflag: tar.TypeReg,
				Name:     root.Name + "/" + filepath.ToSlash(rel),
				Size:     info.Size(),
				Mode:     int64(info.Mode().Perm()),
				ModTime:  info.ModTime(),
				Format:   tar.FormatPAX,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if n, err := io.CopyN(tw, f, info.Size()); err != nil {
				return fmt.Errorf("%s changed while being archived (%d of %d bytes): %w", path, n, info.Size(), err)
			}
			files++
			return nil
		})
		if err != nil {
			return files, err
		}
	}
	return files, tw.Close()
}

// List returns completed backups, newest first.
func (e *Engine) List() ([]*Manifest, error) {
	entries, err := os.ReadDir(e.cfg.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*Manifest
	for _, ent := range entries {
		if !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		m, err := readManifest(filepath.Join(e.cfg.Dir, ent.Name()))
		if err != nil {
			continue // incomplete or foreign directory
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Get finds a completed backup by ID.
func (e *Engine) Get(id uuid.UUID) (*Manifest, error) {
	all, err := e.List()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, fmt.Errorf("backup %s not found", id)
}

func readManifest(dir string) (*Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Format != formatV1 || m.ID == uuid.Nil {
		return nil, errors.New("unsupported manifest")
	}
	m.dir = dir
	return &m, nil
}

// openPart returns a reader of the decrypted part. check, called after the
// reader is drained, compares the encrypted file with the manifest's hash.
func (e *Engine) openPart(m *Manifest, p Part) (io.Reader, func() error, error) {
	wrapped, err := base64.StdEncoding.DecodeString(p.WrappedKey)
	if err != nil {
		return nil, nil, err
	}
	dek, err := e.cfg.KMS.Decrypt(p.KEKID, wrapped)
	if err != nil {
		return nil, nil, fmt.Errorf("unwrap data key (key %s): %w", p.KEKID, err)
	}
	f, err := os.Open(filepath.Join(m.dir, filepath.Base(p.File)))
	if err != nil {
		zero(dek)
		return nil, nil, err
	}
	h := sha256.New()
	dec, err := NewDecrypter(io.TeeReader(f, h), dek, partLabel(m.ID, p.Name))
	zero(dek)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	check := func() error {
		defer f.Close()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != p.SHA256 {
			return fmt.Errorf("%s: checksum mismatch", p.File)
		}
		return nil
	}
	return dec, check, nil
}

// VerifyReport is the outcome of a full read of a backup.
type VerifyReport struct {
	ID         uuid.UUID `json:"id"`
	Parts      []string  `json:"parts"`
	BlobFiles  int       `json:"blob_files"`
	DBObjects  int       `json:"db_objects"`
	VerifiedAt time.Time `json:"verified_at"`
}

// Verify decrypts every part end to end, checks every chunk's
// authentication tag and the file hashes, reads the database archive's table
// of contents with pg_restore --list and walks the blob archive.
func (e *Engine) Verify(ctx context.Context, id uuid.UUID) (*VerifyReport, error) {
	m, err := e.Get(id)
	if err != nil {
		return nil, err
	}
	rep := &VerifyReport{ID: id}
	for _, p := range m.Parts {
		r, check, err := e.openPart(m, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
		switch p.Name {
		case "database":
			rep.DBObjects, err = e.listDump(ctx, r)
		case "blobs":
			rep.BlobFiles, err = walkArchive(r, nil)
			if err == nil && rep.BlobFiles != p.Files {
				err = fmt.Errorf("archive holds %d files, manifest says %d", rep.BlobFiles, p.Files)
			}
		default:
			_, err = io.Copy(io.Discard, r)
		}
		if err == nil {
			_, err = io.Copy(io.Discard, r) // drain to the last chunk
		}
		if cerr := check(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.Name, err)
		}
		rep.Parts = append(rep.Parts, p.Name)
	}
	rep.VerifiedAt = time.Now().UTC()
	return rep, nil
}

func (e *Engine) listDump(ctx context.Context, r io.Reader) (int, error) {
	cmd := exec.CommandContext(ctx, e.cfg.PgRestore, "--list")
	cmd.Stdin = r
	var out, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, max: 64 << 20}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("%s --list: %w: %s", e.cfg.PgRestore, err, strings.TrimSpace(stderr.String()))
	}
	n := 0
	for _, line := range strings.Split(out.String(), "\n") {
		if line != "" && !strings.HasPrefix(line, ";") {
			n++
		}
	}
	return n, nil
}

// walkArchive reads every entry; with extract set it writes each one.
func walkArchive(r io.Reader, extract func(*tar.Header, io.Reader) error) (int, error) {
	tr := tar.NewReader(r)
	n := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if hdr.Typeflag != tar.TypeReg {
			return n, fmt.Errorf("unexpected entry type %q for %s", hdr.Typeflag, hdr.Name)
		}
		if extract != nil {
			if err := extract(hdr, tr); err != nil {
				return n, err
			}
		} else if _, err := io.Copy(io.Discard, tr); err != nil {
			return n, err
		}
		n++
	}
}

// RestoreOptions selects what to restore and where.
type RestoreOptions struct {
	// DatabaseURL is the database to restore into; empty skips the database.
	// Its objects are replaced (pg_restore --clean) in one transaction.
	DatabaseURL string
	// Blobs restores the blob archive into the configured roots.
	Blobs bool
}

// Restore verifies the backup in full, then restores it. Run it with the
// application stopped: it replaces the database contents.
func (e *Engine) Restore(ctx context.Context, id uuid.UUID, opt RestoreOptions) error {
	if opt.DatabaseURL == "" && !opt.Blobs {
		return errors.New("backup: nothing selected to restore")
	}
	if _, err := e.Verify(ctx, id); err != nil {
		return fmt.Errorf("refusing to restore a backup that does not verify: %w", err)
	}
	m, err := e.Get(id)
	if err != nil {
		return err
	}
	for _, p := range m.Parts {
		switch {
		case p.Name == "database" && opt.DatabaseURL != "":
			err = e.restorePart(m, p, func(r io.Reader) error { return e.restoreDatabase(ctx, r, opt.DatabaseURL) })
		case p.Name == "blobs" && opt.Blobs:
			err = e.restorePart(m, p, func(r io.Reader) error { _, err := walkArchive(r, e.extract); return err })
		default:
			continue
		}
		if err != nil {
			return fmt.Errorf("restore %s: %w", p.Name, err)
		}
		slog.InfoContext(ctx, "backup part restored", "component", "backup", "part", p.Name, "backup_id", id)
	}
	return nil
}

func (e *Engine) restorePart(m *Manifest, p Part, fn func(io.Reader) error) error {
	r, check, err := e.openPart(m, p)
	if err != nil {
		return err
	}
	err = fn(r)
	if err == nil {
		_, err = io.Copy(io.Discard, r)
	}
	if cerr := check(); err == nil {
		err = cerr
	}
	return err
}

func (e *Engine) restoreDatabase(ctx context.Context, r io.Reader, target string) error {
	env, err := pgEnv(target)
	if err != nil {
		return err
	}
	dbname := ""
	for _, kv := range env {
		if strings.HasPrefix(kv, "PGDATABASE=") {
			dbname = strings.TrimPrefix(kv, "PGDATABASE=")
		}
	}
	cmd := exec.CommandContext(ctx, e.cfg.PgRestore,
		"--clean", "--if-exists", "--no-owner", "--single-transaction", "--exit-on-error", "--no-password",
		"--dbname", dbname)
	cmd.Env = toolenv.For("postgres", env...)
	cmd.Stdin = r
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", e.cfg.PgRestore, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// extract writes one archived file under its root, refusing any path that
// would land outside it.
func (e *Engine) extract(hdr *tar.Header, r io.Reader) error {
	rootName, rel, ok := strings.Cut(hdr.Name, "/")
	if !ok || rel == "" {
		return fmt.Errorf("invalid archive entry %q", hdr.Name)
	}
	var root string
	for _, rt := range e.cfg.Roots {
		if rt.Name == rootName {
			root = rt.Path
		}
	}
	if root == "" {
		return fmt.Errorf("archive entry %q belongs to unknown root %q", hdr.Name, rootName)
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return fmt.Errorf("archive entry %q escapes its root", hdr.Name)
	}
	dst := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.CopyN(tmp, r, hdr.Size); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(fs.FileMode(hdr.Mode).Perm() & 0o750); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return err
	}
	return os.Chtimes(dst, hdr.ModTime, hdr.ModTime)
}

// Prune deletes completed backups past the retention period, keeping the
// newest KeepMin, and leftovers of interrupted runs older than a day.
func (e *Engine) Prune() error {
	all, err := e.List()
	if err != nil {
		return err
	}
	if e.cfg.Retention > 0 {
		cutoff := time.Now().Add(-e.cfg.Retention)
		for i, m := range all {
			if i >= e.cfg.KeepMin && m.CreatedAt.Before(cutoff) {
				if err := os.RemoveAll(m.dir); err != nil {
					return err
				}
				slog.Info("old backup deleted", "component", "backup", "backup_id", m.ID, "reason", "older than retention")
			}
		}
	}
	entries, _ := os.ReadDir(e.cfg.Dir)
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".partial-") {
			if info, err := ent.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
				os.RemoveAll(filepath.Join(e.cfg.Dir, ent.Name()))
			}
		}
	}
	return nil
}

// pgEnv turns a postgres:// URL into libpq environment variables, so the
// password never appears on a command line.
func pgEnv(raw string) ([]string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("backup: the database URL must be a postgres:// URL")
	}
	env := []string{}
	add := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	add("PGHOST", u.Hostname())
	add("PGPORT", u.Port())
	if u.User != nil {
		add("PGUSER", u.User.Username())
		if pw, ok := u.User.Password(); ok {
			add("PGPASSWORD", pw)
		}
	}
	add("PGDATABASE", strings.TrimPrefix(u.Path, "/"))
	q := u.Query()
	for param, envName := range map[string]string{
		"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT",
		"sslkey": "PGSSLKEY", "connect_timeout": "PGCONNECT_TIMEOUT", "host": "PGHOST",
		"user": "PGUSER", "password": "PGPASSWORD", "dbname": "PGDATABASE",
	} {
		add(envName, q.Get(param))
	}
	return env, nil
}

// Scheduler runs Create on one replica per interval: replicas compete for a
// PostgreSQL advisory lock, and the winner skips the run when a backup
// already succeeded within the interval (recorded in backup_runs).
type Scheduler struct {
	Engine   *Engine
	DB       *sql.DB
	Interval time.Duration
}

const scheduleLockKey = 0x5ec0b4c7 // arbitrary, fixed

// Run blocks until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) {
	check := s.Interval / 24
	if check < time.Minute {
		check = time.Minute
	}
	if check > time.Hour {
		check = time.Hour
	}
	t := time.NewTicker(check)
	defer t.Stop()
	for {
		if err := s.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.ErrorContext(ctx, "scheduled backup failed", "component", "backup", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce makes a backup if this replica holds the lock and one is due.
func (s *Scheduler) RunOnce(ctx context.Context) error {
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, scheduleLockKey).Scan(&got); err != nil {
		return err
	}
	if !got {
		return nil // another replica is running it
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, scheduleLockKey) //nolint:errcheck

	var last sql.NullTime
	if err := conn.QueryRowContext(ctx, `SELECT max(finished_at) FROM backup_runs WHERE status = 'succeeded'`).Scan(&last); err != nil {
		return err
	}
	if last.Valid && time.Since(last.Time) < s.Interval {
		return nil
	}
	runID := uuid.New()
	host, _ := os.Hostname()
	if _, err := conn.ExecContext(ctx, `INSERT INTO backup_runs (run_id, started_at, status, host) VALUES ($1, NOW(), 'running', $2)`, runID, host); err != nil {
		return err
	}
	m, berr := s.Engine.Create(ctx)
	status, msg := "succeeded", ""
	var backupID interface{}
	var size int64
	if berr != nil {
		status, msg = "failed", berr.Error()
	} else {
		backupID, size = m.ID, m.Size()
	}
	if _, err := conn.ExecContext(context.WithoutCancel(ctx),
		`UPDATE backup_runs SET finished_at = NOW(), status = $2, error = NULLIF($3, ''), backup_id = $4, size_bytes = $5 WHERE run_id = $1`,
		runID, status, msg, backupID, size); err != nil {
		return err
	}
	return berr
}

// LastRun reports the newest scheduled run, for health checks.
func LastRun(ctx context.Context, db *sql.DB) (status string, finished time.Time, err error) {
	var ft sql.NullTime
	err = db.QueryRowContext(ctx, `SELECT status, finished_at FROM backup_runs ORDER BY started_at DESC LIMIT 1`).Scan(&status, &ft)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	return status, ft.Time, err
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
