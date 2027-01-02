package backup

import (
	"archive/tar"
	"bufio"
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
	"regexp"
	"slices"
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
	// Optional: the folder may not exist (yet).
	Optional bool
	// Skip, if set, reports whether a folder, by its path in the root, can be
	// left out of a backup that was begun at since.
	Skip func(ctx context.Context, since time.Time, rel string) bool
}

// Config describes what to back up and where.
type Config struct {
	// DatabaseURL is a postgres:// URL of the schema owner or of a BYPASSRLS
	// role that may read every table. Empty skips the database.
	DatabaseURL string
	// Roots are the blob store directories. Empty skips blobs.
	Roots []Root
	// More, if set, returns further roots for each backup. Each has to be there
	// during the whole backup.
	More func(ctx context.Context) ([]Root, error)
	// Locate, if set, says where the files of a root that is not in Roots
	// belong. The folder has to exist: on a drive that is not mounted the files
	// would end up on the wrong disk.
	Locate func(rootName string) (path string, ok bool, err error)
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
	// Psql defaults to the binary on PATH. It runs what pg_restore prints.
	Psql string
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
	// bound is boundByRLS, except in tests without a database
	bound func(ctx context.Context, dbURL string) (bool, error)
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
	if cfg.Psql == "" {
		cfg.Psql = "psql"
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
	return &Engine{cfg: cfg, bound: boundByRLS}, nil
}

// KeepMin is how many backups are kept past the retention period.
func (e *Engine) KeepMin() int { return e.cfg.KeepMin }

// more lists the further roots of a backup made now.
func (e *Engine) more(ctx context.Context) ([]Root, error) {
	if e.cfg.More == nil {
		return nil, nil
	}
	return e.cfg.More(ctx)
}

// Contents names the parts of the backups made now.
func (e *Engine) Contents() []string {
	out := []string{}
	if e.cfg.DatabaseURL != "" {
		out = append(out, "database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if more, err := e.more(ctx); e.hasBlobs() || err != nil || len(more) > 0 {
		out = append(out, "blobs")
	}
	return out
}

// hasBlobs reports whether there is a folder to archive.
func (e *Engine) hasBlobs() bool {
	return slices.ContainsFunc(e.cfg.Roots, func(r Root) bool {
		if !r.Optional {
			return true
		}
		_, err := os.Stat(r.Path)
		return err == nil
	})
}

// Create makes a backup: the database first, then the blobs, so every blob
// the dumped rows refer to is in the archive (blobs are written before the
// rows that point at them).
func (e *Engine) Create(ctx context.Context) (*Manifest, error) {
	more, err := e.more(ctx) // before the dump, which can take long
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	if e.cfg.DatabaseURL == "" && !e.hasBlobs() && len(more) == 0 {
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
	// Again: there may be another one by now
	if more, err = e.more(ctx); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	if e.hasBlobs() || len(more) > 0 {
		var files int
		p, err := e.writePart(ctx, work, m.ID, "blobs", "blobs.tar.enc", func(ctx context.Context, w io.Writer) error {
			n, err := e.archiveBlobs(ctx, w, more, m.CreatedAt)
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
	// Custom format: compressed, and pg_restore can pick objects
	args := []string{"--format=custom", "--no-password"}
	bound, err := e.bound(ctx, e.cfg.DatabaseURL)
	if err != nil {
		return err
	}
	if bound {
		// The policies let every row through with this setting, so the dump is
		// complete although the role is bound by them
		args = append(args, "--enable-row-security")
		env = append(env, "PGOPTIONS=-c app.bypass_rls=on")
	}
	cmd := exec.CommandContext(ctx, e.cfg.PgDump, args...)
	cmd.Env = toolenv.For("postgres", env...)
	cmd.Stdout = w
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", e.cfg.PgDump, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// boundByRLS reports whether row-level security applies to the role of a
// database URL, as it does to a schema owner that is neither a superuser nor
// BYPASSRLS (a managed PostgreSQL's usual owner). It fails if a policy other
// than the tenant one could then hide rows from the dump.
func boundByRLS(ctx context.Context, dbURL string) (bool, error) {
	// The driver ends a stuck TLS handshake by this setting only, not by ctx
	if u, err := url.Parse(dbURL); err == nil && !u.Query().Has("connect_timeout") {
		q := u.Query()
		q.Set("connect_timeout", "15")
		u.RawQuery = q.Encode()
		dbURL = u.String()
	}
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		return false, nil // pg_dump reports it
	}
	defer db.Close()
	qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var bound bool
	var other sql.NullString
	if err := db.QueryRowContext(qctx, `SELECT NOT (rolsuper OR rolbypassrls),
		(SELECT string_agg(schemaname || '.' || tablename, ', ') FROM pg_policies WHERE qual IS DISTINCT FROM 'app_rls_allows(tenant_id)')
		FROM pg_roles WHERE rolname = current_user`).Scan(&bound, &other); err != nil {
		slog.WarnContext(ctx, "could not check the backup role", "component", "backup", "error", err)
		return false, nil // pg_dump refuses to dump a table it cannot read in full
	}
	if bound && other.Valid {
		return false, fmt.Errorf("the backup role is bound by row-level security policies on %s; set BACKUP_DATABASE_URL to a BYPASSRLS role", other.String)
	}
	return bound, nil
}

func (e *Engine) excluded(path string) bool {
	for _, x := range e.cfg.Exclude {
		if path == x || strings.HasPrefix(path, x+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func (e *Engine) archiveBlobs(ctx context.Context, w io.Writer, more []Root, since time.Time) (int, error) {
	tw := tar.NewWriter(w)
	files := 0
	for i, root := range slices.Concat(e.cfg.Roots, more) {
		there := func() error { return nil }
		if i >= len(e.cfg.Roots) {
			before, err := os.Stat(root.Path)
			if err != nil {
				return files, err
			}
			there = func() error {
				after, err := os.Stat(root.Path)
				if err == nil && !os.SameFile(before, after) {
					err = fmt.Errorf("%s is on another drive now", root.Path)
				}
				return err
			}
		}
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
			rel, err := filepath.Rel(root.Path, path)
			if err != nil {
				return err
			}
			if d.IsDir() && root.Skip != nil && root.Skip(ctx, since, filepath.ToSlash(rel)) {
				return filepath.SkipDir
			}
			if !d.Type().IsRegular() {
				return nil // directories are implied; links and devices are not archived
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
		if err == nil {
			err = there() // files of a drive that went away look like removed ones
		}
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
	return e.verify(ctx, id, nil)
}

// verify also calls eachFile, if set, for every file in the blob archive.
func (e *Engine) verify(ctx context.Context, id uuid.UUID, eachFile func(*tar.Header) error) (*VerifyReport, error) {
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
			var each func(*tar.Header, io.Reader) error
			if eachFile != nil {
				each = func(hdr *tar.Header, r io.Reader) error {
					if err := eachFile(hdr); err != nil {
						return err
					}
					_, err := io.Copy(io.Discard, r)
					return err
				}
			}
			rep.BlobFiles, err = walkArchive(r, each)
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
	toc, err := e.dumpContents(ctx, r)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(toc, "\n") {
		if line != "" && !strings.HasPrefix(line, ";") {
			n++
		}
	}
	return n, nil
}

// dumpContents is a database archive's table of contents.
func (e *Engine) dumpContents(ctx context.Context, r io.Reader) (string, error) {
	cmd := exec.CommandContext(ctx, e.cfg.PgRestore, "--list")
	cmd.Env = toolenv.For("postgres")
	cmd.Stdin = r
	var out, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &out, max: 64 << 20}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: 8 << 10}
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s --list: %w: %s", e.cfg.PgRestore, err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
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
	// Its objects are replaced in one transaction.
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
	var place func(*tar.Header) error
	if opt.Blobs { // before anything is replaced
		known := map[string]bool{}
		place = func(hdr *tar.Header) error {
			name, _, _ := strings.Cut(hdr.Name, "/")
			if known[name] {
				return nil
			}
			known[name] = true
			_, _, err := e.rootOf(name)
			return err
		}
	}
	if _, err := e.verify(ctx, id, place); err != nil {
		return fmt.Errorf("refusing to restore a backup that does not verify: %w", err)
	}
	m, err := e.Get(id)
	if err != nil {
		return err
	}
	for _, p := range m.Parts {
		switch {
		case p.Name == "database" && opt.DatabaseURL != "":
			var toc string
			if err = e.restorePart(m, p, func(r io.Reader) (err error) { toc, err = e.dumpContents(ctx, r); return err }); err == nil {
				err = e.restorePart(m, p, func(r io.Reader) error { return e.restoreDatabase(ctx, r, toc, opt.DatabaseURL) })
			}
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

// restorePreamble creates the group role the dump grants its tables to. Roles
// belong to a server, not to a database, so a dump never holds them and a new
// server lacks this one. The application's own login role is made at start.
const restorePreamble = `DO $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'securestor_app') THEN
		CREATE ROLE securestor_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
	END IF;
END $$;
`

// defaultACL matches the default privileges in a table of contents. They name
// the role that owned the schema, which the target may not have, and the
// server sets them again when it starts.
var defaultACL = regexp.MustCompile(`(?m)^\d+; \d+ \d+ DEFAULT ACL .*\n?`)

// restoreDatabase replaces the target's objects in one transaction. pg_restore
// writes the statements and psql runs them, because pg_restore 17 and later
// also send "SET transaction_timeout", which older servers refuse.
func (e *Engine) restoreDatabase(ctx context.Context, r io.Reader, toc, target string) error {
	env, err := pgEnv(target)
	if err != nil {
		return err
	}
	list, err := os.CreateTemp("", "securestor-restore-*")
	if err != nil {
		return err
	}
	defer os.Remove(list.Name())
	_, err = list.WriteString(defaultACL.ReplaceAllString(toc, ""))
	if cerr := list.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}

	// Cancelling ends psql before it can commit
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var dumpErr, sqlErr bytes.Buffer
	read := exec.CommandContext(ctx, e.cfg.PgRestore,
		"--clean", "--if-exists", "--no-owner", "--exit-on-error", "--use-list", list.Name(), "--file=-")
	read.Env = toolenv.For("postgres")
	read.Stdin = r
	read.Stderr = &limitedBuffer{buf: &dumpErr, max: 8 << 10}
	statements, err := read.StdoutPipe()
	if err != nil {
		return err
	}
	run := exec.CommandContext(ctx, e.cfg.Psql,
		"--no-psqlrc", "--quiet", "--no-password", "--single-transaction", "--set=ON_ERROR_STOP=1", "--file=-")
	run.Env = toolenv.For("postgres", append(env, "PGOPTIONS=-c client_min_messages=warning")...)
	run.WaitDelay = time.Second // once ended, do not wait for its pipes
	run.Stdout = io.Discard
	run.Stderr = &limitedBuffer{buf: &sqlErr, max: 8 << 10}
	input, err := run.StdinPipe()
	if err != nil {
		return err
	}
	if err := run.Start(); err != nil {
		return err
	}
	if err := read.Start(); err != nil {
		cancel()
		_ = run.Wait()
		return err
	}
	_, copyErr := io.WriteString(input, restorePreamble)
	if copyErr == nil {
		copyErr = copyStatements(input, statements)
	}
	if copyErr != nil {
		// psql stopped reading: its own error says why. Unblock pg_restore.
		_, _ = io.Copy(io.Discard, statements)
	}
	if err := read.Wait(); err != nil {
		cancel() // the statements are incomplete: psql must not see their end
		_ = run.Wait()
		return fmt.Errorf("%s: %w: %s", e.cfg.PgRestore, err, strings.TrimSpace(dumpErr.String()))
	}
	input.Close()
	if err := run.Wait(); err != nil {
		return fmt.Errorf("%s: %w: %s", e.cfg.Psql, err, strings.TrimSpace(sqlErr.String()))
	}
	return copyErr
}

// copyStatements copies pg_restore's output, leaving out the setting in its
// first lines that PostgreSQL 16 and earlier do not know.
func copyStatements(w io.Writer, r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for i := 0; i < 100; i++ {
		line, err := br.ReadString('\n')
		if strings.TrimSpace(line) != "SET transaction_timeout = 0;" {
			if _, werr := io.WriteString(w, line); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
	_, err := io.Copy(w, br)
	return err
}

// rootOf says where the files of a root belong on this server, and whether that
// folder has to be there already.
func (e *Engine) rootOf(name string) (path string, mustExist bool, err error) {
	for _, r := range e.cfg.Roots {
		if r.Name == name {
			return r.Path, false, nil
		}
	}
	if e.cfg.Locate != nil {
		path, ok, err := e.cfg.Locate(name)
		if err != nil {
			return "", true, err
		}
		if ok {
			if _, err := os.Stat(path); err != nil {
				return "", true, fmt.Errorf("mount the drive of the storage zone first; if it is a new, empty drive, create the folder %s on it: %w", path, err)
			}
			return path, true, nil
		}
	}
	return "", false, fmt.Errorf("unknown root %q", name)
}

// mkdirsIn creates the folders rel in root, but never root itself.
func mkdirsIn(root, rel string) error {
	at := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		if err := os.Mkdir(at, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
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
	root, mustExist, err := e.rootOf(rootName)
	if err != nil {
		return fmt.Errorf("archive entry %q: %w", hdr.Name, err)
	}
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return fmt.Errorf("archive entry %q escapes its root", hdr.Name)
	}
	dst := filepath.Join(root, filepath.FromSlash(rel))
	if mustExist {
		err = mkdirsIn(root, filepath.Dir(filepath.FromSlash(rel)))
	} else {
		err = os.MkdirAll(filepath.Dir(dst), 0o750)
	}
	if err != nil {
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
