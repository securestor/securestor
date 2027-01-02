package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testKMS wraps keys with AES-GCM under a fixed key, like a local KMS.
type testKMS struct{ aead cipher.AEAD }

func newTestKMS(t *testing.T) *testKMS {
	k := make([]byte, 32)
	rand.Read(k)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return &testKMS{aead: g}
}

func (k *testKMS) Encrypt(id string, pt []byte) ([]byte, error) {
	n := make([]byte, k.aead.NonceSize())
	rand.Read(n)
	return append(n, k.aead.Seal(nil, n, pt, []byte(id))...), nil
}

func (k *testKMS) Decrypt(id string, ct []byte) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(ct) < ns {
		return nil, errors.New("short")
	}
	return k.aead.Open(nil, ct[:ns], ct[ns:], []byte(id))
}

func TestStreamRoundTripAndTamper(t *testing.T) {
	key := make([]byte, 32)
	rand.Read(key)
	for _, size := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 3*ChunkSize + 7} {
		plain := make([]byte, size)
		rand.Read(plain)
		var buf bytes.Buffer
		enc, err := NewEncrypter(&buf, key, "id/part")
		if err != nil {
			t.Fatal(err)
		}
		// odd write sizes
		for p := plain; len(p) > 0; {
			n := 1000
			if n > len(p) {
				n = len(p)
			}
			enc.Write(p[:n])
			p = p[n:]
		}
		enc.Close()
		sealed := buf.Bytes()

		got, err := readAll(sealed, key, "id/part")
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: round trip failed: %v", size, err)
		}
		if _, err := readAll(sealed, key, "other/part"); err == nil {
			t.Fatalf("size %d: part from another backup accepted", size)
		}
		flipped := append([]byte(nil), sealed...)
		flipped[len(flipped)-1] ^= 1
		if _, err := readAll(flipped, key, "id/part"); err == nil {
			t.Fatalf("size %d: modified stream accepted", size)
		}
		if size > ChunkSize {
			// drop the last chunk: a valid prefix must not pass as complete
			cut := len(magic) + 1 + prefixSize + 4 + ChunkSize + 16
			if _, err := readAll(sealed[:cut], key, "id/part"); err == nil {
				t.Fatalf("size %d: truncated stream accepted", size)
			}
		}
	}
}

func readAll(sealed, key []byte, label string) ([]byte, error) {
	d, err := NewDecrypter(bytes.NewReader(sealed), key, label)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(d)
}

// fakeTools writes pg_dump and pg_restore stand-ins. pg_dump prints a fixed
// archive and records its environment; pg_restore --list checks the archive,
// and a restore copies stdin to a file.
func fakeTools(t *testing.T, dir string) (dump, restore, restored string) {
	t.Helper()
	dump = filepath.Join(dir, "pg_dump")
	restore = filepath.Join(dir, "pg_restore")
	restored = filepath.Join(dir, "restored.pgdump")
	os.WriteFile(dump, []byte(`#!/bin/sh
env | grep '^PG' > "`+dir+`/dump.env"
echo "$@" > "`+dir+`/dump.args"
printf 'PGDMP fake archive\ntable users\ntable artifacts\n'
`), 0o755)
	os.WriteFile(restore, []byte(`#!/bin/sh
if [ "$1" = "--list" ]; then
  head -c 5 | grep -q PGDMP || { echo "not an archive" >&2; exit 1; }
  cat >/dev/null
  printf '; header\n1; TABLE users\n2; TABLE artifacts\n'
  exit 0
fi
echo "$@" > "`+dir+`/restore.args"
env | grep '^PG' > "`+dir+`/restore.env"
cat >/dev/null
[ -e "`+dir+`/restore.fails" ] && { echo 'SELECT 1;'; echo "damaged" >&2; exit 1; }
printf 'SET lock_timeout = 0;\nSET transaction_timeout = 0;\nCREATE TABLE users();\n'
`), 0o755)
	os.WriteFile(filepath.Join(dir, "psql"), []byte(`#!/bin/sh
echo "$@" > "`+dir+`/psql.args"
env | grep '^PG' > "`+dir+`/psql.env"
cat > "`+restored+`.partial" && mv "`+restored+`.partial" "`+restored+`"
`), 0o755)
	return
}

func newTestEngine(t *testing.T) (*Engine, string, string) {
	t.Helper()
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(filepath.Join(data, "artifacts", "ab"), 0o755)
	os.WriteFile(filepath.Join(data, "artifacts", "ab", "blob1"), bytes.Repeat([]byte("x"), 200_000), 0o640)
	os.WriteFile(filepath.Join(data, "metadata.json"), []byte(`{"a":1}`), 0o640)
	os.MkdirAll(filepath.Join(data, "keys"), 0o700)
	os.WriteFile(filepath.Join(data, "keys", "master.key"), []byte("secret"), 0o600)
	dump, restore, _ := fakeTools(t, dir)
	e, err := New(Config{
		DatabaseURL: "postgres://owner:s3cret@db.internal:5433/securestor?sslmode=verify-full",
		Roots:       []Root{{Name: "storage", Path: data}},
		Exclude:     []string{filepath.Join(data, "keys", "master.key")},
		Dir:         filepath.Join(data, "backups"), // inside the root: must not archive itself
		KMS:         newTestKMS(t),
		KEKID:       "backup-kek",
		PgDump:      dump,
		PgRestore:   restore,
		Psql:        filepath.Join(dir, "psql"),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.bound = func(context.Context, string) (bool, error) { return false, nil }
	return e, dir, data
}

func TestCreateVerifyRestore(t *testing.T) {
	e, dir, data := newTestEngine(t)
	ctx := context.Background()

	m, err := e.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Parts) != 2 || m.Parts[1].Files != 2 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	// The password reaches pg_dump through the environment, never argv
	args, _ := os.ReadFile(filepath.Join(dir, "dump.args"))
	env, _ := os.ReadFile(filepath.Join(dir, "dump.env"))
	if strings.Contains(string(args), "s3cret") || !strings.Contains(string(env), "PGPASSWORD=s3cret") ||
		!strings.Contains(string(env), "PGSSLMODE=verify-full") || !strings.Contains(string(env), "PGPORT=5433") {
		t.Fatalf("pg_dump args %q env %q", args, env)
	}
	// Nothing readable on disk
	raw, _ := os.ReadFile(filepath.Join(m.dir, "database.pgdump.enc"))
	if bytes.Contains(raw, []byte("PGDMP")) {
		t.Fatal("database dump stored in clear")
	}

	rep, err := e.Verify(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DBObjects != 2 || rep.BlobFiles != 2 {
		t.Fatalf("verify report %+v", rep)
	}

	// Lose the blobs, then restore everything
	os.RemoveAll(filepath.Join(data, "artifacts"))
	os.Remove(filepath.Join(data, "metadata.json"))
	if err := e.Restore(ctx, m.ID, RestoreOptions{DatabaseURL: "postgres://owner@newdb:5432/restored", Blobs: true}); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(filepath.Join(data, "artifacts", "ab", "blob1"))
	if err != nil || len(blob) != 200_000 {
		t.Fatalf("blob not restored: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "restored.pgdump"))
	if s := string(got); !strings.Contains(s, "CREATE TABLE users") || !strings.Contains(s, "CREATE ROLE securestor_app") || strings.Contains(s, "transaction_timeout") {
		t.Fatalf("psql got %q", got)
	}
	rargs, _ := os.ReadFile(filepath.Join(dir, "restore.args"))
	pargs, _ := os.ReadFile(filepath.Join(dir, "psql.args"))
	penv, _ := os.ReadFile(filepath.Join(dir, "psql.env"))
	all := string(rargs) + string(pargs) + string(penv)
	for _, want := range []string{"--clean", "--exit-on-error", "--single-transaction", "ON_ERROR_STOP=1", "PGDATABASE=restored"} {
		if !strings.Contains(all, want) {
			t.Errorf("restore %q missing %q", all, want)
		}
	}
}

// psql commits what it was given when its input ends, so a restore that
// cannot read the whole dump must end psql first.
func TestIncompleteRestoreIsNotCommitted(t *testing.T) {
	e, dir, _ := newTestEngine(t)
	m, err := e.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "restore.fails"), nil, 0o600)
	err = e.Restore(context.Background(), m.ID, RestoreOptions{DatabaseURL: "postgres://owner@newdb:5432/restored"})
	if err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "restored.pgdump")); err == nil {
		t.Fatal("psql saw the end of incomplete statements")
	}
}

func TestBackupDoesNotIncludeItselfOrTheMasterKey(t *testing.T) {
	e, _, _ := newTestEngine(t)
	ctx := context.Background()
	if _, err := e.Create(ctx); err != nil {
		t.Fatal(err)
	}
	m, err := e.Create(ctx) // the first backup sits inside the root now
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	r, check, err := e.openPart(m, m.Parts[1])
	if err != nil {
		t.Fatal(err)
	}
	walkArchive(r, func(h *tar.Header, rd io.Reader) error {
		names = append(names, h.Name)
		io.Copy(io.Discard, rd)
		return nil
	})
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if strings.Contains(n, "backups/") || strings.Contains(n, "master.key") {
			t.Fatalf("archive contains %s", n)
		}
	}
}

func TestTamperedBackupIsNotRestored(t *testing.T) {
	e, dir, _ := newTestEngine(t)
	ctx := context.Background()
	m, err := e.Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(m.dir, "blobs.tar.enc")
	raw, _ := os.ReadFile(p)
	raw[len(raw)/2] ^= 0xff
	os.WriteFile(p, raw, 0o600)

	if _, err := e.Verify(ctx, m.ID); err == nil {
		t.Fatal("tampered backup verified")
	}
	err = e.Restore(ctx, m.ID, RestoreOptions{DatabaseURL: "postgres://x@h/db", Blobs: true})
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("restore of tampered backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "restored.pgdump")); err == nil {
		t.Fatal("database was restored from a tampered backup")
	}
}

func TestExtractRefusesPathsOutsideTheRoot(t *testing.T) {
	e, dir, _ := newTestEngine(t)
	for _, name := range []string{"storage/../../evil", "storage//abs", "other/file", "storage"} {
		err := e.extract(&tar.Header{Name: name, Size: 1, Mode: 0o644, ModTime: time.Now()}, strings.NewReader("x"))
		if err == nil {
			t.Errorf("entry %q accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "evil")); err == nil {
		t.Fatal("file written outside the root")
	}
}

func TestPruneKeepsNewest(t *testing.T) {
	e, _, _ := newTestEngine(t)
	e.cfg.Retention = time.Nanosecond
	e.cfg.KeepMin = 2
	for i := 0; i < 4; i++ {
		if _, err := e.Create(context.Background()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // directory names have second precision
	}
	all, _ := e.List()
	if len(all) != 2 {
		t.Fatalf("%d backups left, want 2", len(all))
	}
}

func TestFailedDumpLeavesNoBackup(t *testing.T) {
	e, dir, _ := newTestEngine(t)
	os.WriteFile(e.cfg.PgDump, []byte("#!/bin/sh\necho 'connection refused' >&2\nexit 1\n"), 0o755)
	_, err := e.Create(context.Background())
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error %v", err)
	}
	all, _ := e.List()
	entries, _ := os.ReadDir(e.cfg.Dir)
	if len(all) != 0 || len(entries) != 0 {
		t.Fatalf("partial backup left behind in %s", dir)
	}
}

// What a root skips is not archived, and nothing else is missing.
func TestRootSkips(t *testing.T) {
	e, _, _ := newTestEngine(t)
	zone := t.TempDir()
	for _, name := range []string{"a/file/part", "a/copy/part", "a/copy/deep/part", "b/part"} {
		path := filepath.Join(zone, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.cfg.More = func(context.Context) ([]Root, error) {
		return []Root{{Name: "zone", Path: zone, Skip: func(_ context.Context, since time.Time, rel string) bool {
			return rel == "a/copy" && time.Since(since) < time.Minute
		}}}, nil
	}
	m, err := e.Create(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if m.Parts[1].Files != 4 { // two of the storage
		t.Fatalf("%d files archived, want 4", m.Parts[1].Files)
	}
}
