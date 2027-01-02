package zones

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/storage"
)

func TestMayCopy(t *testing.T) {
	zone := func(kind string, confined bool) *Zone {
		return &Zone{ID: uuid.New(), Name: kind, Kind: kind, Confined: confined}
	}
	def := &Zone{ID: DefaultID, Name: "Default", Kind: KindDefault}
	must(t, mayCopy(def, zone(KindFolder, false)))
	must(t, mayCopy(def, zone(KindObjectStore, true)))
	must(t, mayCopy(zone(KindFolder, true), zone(KindFolder, true)))
	wantRefused(t, mayCopy(zone(KindFolder, true), zone(KindObjectStore, false)), "may not leave")
	wantRefused(t, mayCopy(zone(KindFolder, false), def), "cannot hold copies")
	z := zone(KindFolder, true)
	wantRefused(t, mayCopy(z, z), "itself")
}

func TestWaitAfter(t *testing.T) {
	for _, c := range []struct {
		failures int
		want     time.Duration
	}{{0, time.Minute}, {1, time.Minute}, {2, 2 * time.Minute}, {6, 32 * time.Minute}, {7, time.Hour}, {1 << 30, time.Hour}} {
		if got := waitAfter(c.failures, time.Minute, maxCopyRetry); got != c.want {
			t.Errorf("after %d failures: %v, want %v", c.failures, got, c.want)
		}
	}
}

func TestJudge(t *testing.T) {
	down := &net.OpError{Op: "dial", Err: errors.New("connection refused")}
	for name, c := range map[string]struct {
		err  error
		want afterCopy
	}{
		"copied":                  {nil, afterCopy{}},
		"changed meanwhile":       {fmt.Errorf("record a copy: %w", errChanged), afterCopy{}},
		"target down":             {&targetError{down}, afterCopy{pause: true}},
		"target cannot be opened": {&targetError{&Unavailable{"Drive", storage.ErrNotMounted}}, afterCopy{pause: true}},
		"target refuses":          {&targetError{errors.New("access denied")}, afterCopy{pause: true, retry: true}},
		"source down":             {down, afterCopy{retry: true}},
		"damaged file":            {&unreadable{errors.New("checksum")}, afterCopy{retry: true}},
	} {
		if got := judge(c.err); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

// A copy in a folder can be told from a file, so that it is not backed up.
func TestCopyInFolder(t *testing.T) {
	dir := t.TempDir()
	bs, err := storage.InFolder(storage.StorageConfig{DataShards: 2, ParityShards: 1}, dir)
	must(t, err)
	own := bs.Own()
	p := &place{id: uuid.New(), kind: KindFolder, own: &own}
	r := repo{uuid.New(), uuid.New()}
	f := file{BlobKey: r.key("some/file"), tenant: r.tenant, repo: r.id}
	ctx := context.Background()
	data := random(100_000)
	sum := sha256.Sum256(data)
	l := &location{size: int64(len(data)), sha256: hex.EncodeToString(sum[:])}

	key := copyKey(p)
	_, err = p.write(ctx, f, key, bytes.NewReader(data))
	must(t, err)
	_, err = p.write(ctx, f, "f"+randomHex(16), bytes.NewReader(data))
	must(t, err)
	copies, files := 0, 0
	must(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if IsCopy(filepath.ToSlash(rel)) {
			copies++
		} else {
			files++
		}
		return err
	}))
	if copies == 0 || copies != files {
		t.Errorf("%d files of the copy and %d of the file", copies, files)
	}
	for _, rel := range []string{".", r.tenant.String(), r.tenant.String() + "/" + r.id.String(), "copy-" + randomHex(16)} {
		if IsCopy(rel) {
			t.Errorf("%s is no copy", rel)
		}
	}

	must(t, readCopy(ctx, p, f, key, l))
	other := *l
	other.sha256 = hex.EncodeToString(make([]byte, 32))
	if readCopy(ctx, p, f, key, &other) == nil {
		t.Error("a copy of another version was accepted")
	}
	if err := readCopy(ctx, p, f, copyKey(p), l); !missing(err) {
		t.Errorf("a missing copy: %v", err)
	}
	if k := copyKey(&place{kind: KindObjectStore}); IsCopy(r.tenant.String()+"/"+r.id.String()+"/"+k) || k[:6] != "files/" {
		t.Errorf("the key %s shows that it is a copy", k)
	}
}

func TestCopyWorkersAreLimited(t *testing.T) {
	m := &Manager{}
	a, b := uuid.New(), uuid.New()
	for range copyWorkers {
		if !m.takeCopyWorker(a) {
			t.Fatal("refused too early")
		}
	}
	if m.takeCopyWorker(a) {
		t.Error("too many copies at a time")
	}
	if !m.takeCopyWorker(b) {
		t.Error("one target holds up another")
	}
	m.releaseCopyWorker(a)
	if !m.takeCopyWorker(a) {
		t.Error("not used again")
	}
}
