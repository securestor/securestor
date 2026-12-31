package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func newStriped(t *testing.T, k, m, block int, vols []string) *BlobStorage {
	t.Helper()
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: k, ParityShards: m, BlockSize: block, ShardPaths: vols})
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func seeded(n int, seed int64) []byte {
	b := make([]byte, n)
	rand.New(rand.NewSource(seed)).Read(b)
	return b
}

// Sizes around block and stripe boundaries round-trip, with checksum and size reported.
func TestStripedRoundTripBoundaries(t *testing.T) {
	ctx := context.Background()
	bs := newStriped(t, 4, 2, 64, nil) // stripe = 256 bytes
	for _, n := range []int{0, 1, 63, 64, 65, 255, 256, 257, 511, 512, 5000} {
		blob := seeded(n, int64(n))
		id := fmt.Sprintf("b%d", n)
		res, err := bs.Put(ctx, "t", "r", id, bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		sum := sha256.Sum256(blob)
		if res.Size != int64(n) || res.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("%d: result %+v", n, res)
		}
		got, err := bs.DownloadArtifact(ctx, "t", "r", id)
		if err != nil || !bytes.Equal(got, blob) {
			t.Fatalf("%d bytes: round trip failed: %v", n, err)
		}
	}
}

// Any byte range can be read without the rest of the blob, also when degraded.
func TestStripedRandomAccess(t *testing.T) {
	ctx := context.Background()
	vols := volumes(t, 3)
	bs := newStriped(t, 4, 2, 64, vols)
	blob := seeded(10_000, 7)
	if _, err := bs.Put(ctx, "t", "r", "a", bytes.NewReader(blob)); err != nil {
		t.Fatal(err)
	}
	check := func(label string) {
		obj, err := bs.Open(ctx, "t", "r", "a")
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		defer obj.Close()
		r := rand.New(rand.NewSource(1))
		for i := 0; i < 300; i++ {
			off := r.Int63n(int64(len(blob)))
			n := r.Intn(700) + 1
			buf := make([]byte, n)
			got, err := obj.ReadAt(buf, off)
			want := blob[off:min(off+int64(n), int64(len(blob)))]
			if got != len(want) || !bytes.Equal(buf[:got], want) {
				t.Fatalf("%s: ReadAt(%d, %d) = %d, %v", label, n, off, got, err)
			}
			if got < n && err != io.EOF {
				t.Fatalf("%s: short read without EOF", label)
			}
		}
		// Seek + Read through the middle
		obj.Seek(4321, io.SeekStart)
		part := make([]byte, 999)
		if _, err := io.ReadFull(obj, part); err != nil || !bytes.Equal(part, blob[4321:4321+999]) {
			t.Fatalf("%s: seek/read mismatch: %v", label, err)
		}
	}
	check("healthy")

	// Lose a whole volume (2 of 6 shards): still served, from parity
	os.RemoveAll(vols[0])
	check("one volume lost")
}

// A corrupt block is detected by its checksum and rebuilt; Verify names the shard.
func TestStripedCorruptBlockRebuilt(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	bs, _ := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, BlockSize: 64})
	blob := seeded(3000, 3)
	bs.Put(ctx, "t", "r", "a", bytes.NewReader(blob))

	shard := onlyMatch(t, filepath.Join(base, "t", "r", "a", "shard-2-*.ec"))
	raw, _ := os.ReadFile(shard)
	raw[(64+32)*5+10] ^= 0x01 // a byte inside the 6th block
	os.WriteFile(shard, raw, 0o600)

	got, err := bs.DownloadArtifact(ctx, "t", "r", "a")
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("corrupt block not rebuilt: %v", err)
	}
	ok, bad, _ := bs.VerifyIntegrity(ctx, "t", "r", "a")
	if ok || len(bad) != 1 || bad[0] != 2 {
		t.Fatalf("VerifyIntegrity = %v %v", ok, bad)
	}

	// Too many damaged shards: the read fails instead of returning bad data
	for _, i := range []int{0, 1} {
		os.Remove(onlyMatch(t, filepath.Join(base, "t", "r", "a", fmt.Sprintf("shard-%d-*.ec", i))))
	}
	if _, err := bs.DownloadArtifact(ctx, "t", "r", "a"); err == nil {
		t.Fatal("read succeeded with 3 of 6 shards damaged in a 4+2 layout")
	}
}

// Memory stays bounded by the stripe, not the blob: 96 MiB in and out.
func TestStripedMemoryIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 96 MiB")
	}
	ctx := context.Background()
	bs := newStriped(t, 6, 3, 0, nil) // defaults: 256 KiB blocks
	const size = 96 << 20

	alloc := func(f func()) uint64 {
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		f()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	src := io.LimitReader(rand.New(rand.NewSource(9)), size)
	var res PutResult
	up := alloc(func() {
		var err error
		if res, err = bs.Put(ctx, "t", "r", "big", src); err != nil {
			t.Fatal(err)
		}
	})
	if res.Size != size {
		t.Fatalf("stored %d bytes", res.Size)
	}
	down := alloc(func() {
		obj, err := bs.Open(ctx, "t", "r", "big")
		if err != nil {
			t.Fatal(err)
		}
		defer obj.Close()
		h := sha256.New()
		if _, err := io.Copy(h, obj); err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(h.Sum(nil)) != res.SHA256 {
			t.Fatal("checksum mismatch")
		}
	})
	t.Logf("allocated: upload %d KiB, download %d KiB for a %d MiB blob", up>>10, down>>10, size>>20)
	const limit = 12 << 20
	if up > limit || down > limit {
		t.Fatalf("not streaming: upload allocated %d MiB, download %d MiB", up>>20, down>>20)
	}
}

// Blobs written by the previous (whole-blob) format stay readable and deletable.
func TestLegacyFormatStillReadable(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	bs, _ := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2})
	blob := seeded(5000, 11)

	// Write it exactly as the old UploadArtifact did
	shards, err := bs.erasureCoder.Encode(append([]byte(nil), blob...))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "t", "r", "old")
	os.MkdirAll(dir, 0o755)
	meta := BlobMetadata{ArtifactID: "old", OriginalSize: len(blob), TotalShards: 6, DataShards: 4, ParityShards: 2,
		Checksum: calculateChecksum(blob), UploadedAt: time.Now(), ShardChecksums: map[int]string{}}
	for i, s := range shards {
		meta.ShardChecksums[i] = calculateChecksum(s)
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("shard-%d.bin", i)), s, 0o644)
	}
	raw, _ := json.Marshal(meta)
	os.WriteFile(filepath.Join(dir, "metadata.json"), raw, 0o644)
	os.Remove(filepath.Join(dir, "shard-0.bin")) // and degraded

	obj, err := bs.Open(ctx, "t", "r", "old")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(obj)
	obj.Close()
	if !bytes.Equal(got, blob) || obj.Size() != int64(len(blob)) {
		t.Fatal("legacy blob unreadable")
	}

	// Overwriting it replaces the old shard files with a striped generation
	bs.Put(ctx, "t", "r", "old", bytes.NewReader([]byte("new")))
	if m, _ := filepath.Glob(filepath.Join(dir, "shard-*.bin")); len(m) != 0 {
		t.Fatalf("legacy shards left behind: %v", m)
	}
	if got, _ := bs.DownloadArtifact(ctx, "t", "r", "old"); string(got) != "new" {
		t.Fatalf("got %q", got)
	}
}

// A failed upload leaves the previous version intact and no partial files.
func TestFailedUploadKeepsPreviousVersion(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	bs, _ := NewBlobStorage(StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2, BlockSize: 64})
	bs.Put(ctx, "t", "r", "a", bytes.NewReader([]byte("version one")))

	failing := io.MultiReader(bytes.NewReader(seeded(1000, 1)), errReader{})
	if _, err := bs.Put(ctx, "t", "r", "a", failing); err == nil {
		t.Fatal("upload from a failing reader succeeded")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := bs.Put(cctx, "t", "r", "a", bytes.NewReader(seeded(1000, 2))); err == nil {
		t.Fatal("cancelled upload succeeded")
	}
	if got, err := bs.DownloadArtifact(ctx, "t", "r", "a"); err != nil || string(got) != "version one" {
		t.Fatalf("previous version lost: %q %v", got, err)
	}
	if m, _ := filepath.Glob(filepath.Join(base, "t", "r", "a", "shard-*")); len(m) != 6 {
		t.Fatalf("expected only the 6 committed shards, found %v", m)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, fmt.Errorf("connection reset") }

// Uploads no longer serialize on one global lock, and concurrent writers and
// readers of the same blob always see a complete version.
func TestConcurrentUploadsAndReads(t *testing.T) {
	ctx := context.Background()
	bs := newStriped(t, 4, 2, 64, volumes(t, 2))
	versions := [][]byte{seeded(2000, 1), seeded(3000, 2), seeded(700, 3)}
	bs.Put(ctx, "t", "r", "shared", bytes.NewReader(versions[0]))

	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for w := 0; w < 8; w++ {
		wg.Add(2)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				v := versions[(w+i)%len(versions)]
				if _, err := bs.Put(ctx, "t", "r", "shared", bytes.NewReader(v)); err != nil {
					errs <- err
				}
				own := seeded(500+w, int64(w))
				if _, err := bs.Put(ctx, "t", "r", fmt.Sprintf("own-%d", w), bytes.NewReader(own)); err != nil {
					errs <- err
				}
			}
		}(w)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				got, err := bs.DownloadArtifact(ctx, "t", "r", "shared")
				if err != nil {
					errs <- err
					continue
				}
				ok := false
				for _, v := range versions {
					ok = ok || bytes.Equal(got, v)
				}
				if !ok {
					errs <- fmt.Errorf("read a torn blob of %d bytes", len(got))
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestBlobKeysCannotEscapeStorage(t *testing.T) {
	ctx := context.Background()
	bs := newStriped(t, 4, 2, 64, nil)
	for _, k := range [][3]string{{"..", "r", "a"}, {"t", "r", "../../etc"}, {"t", "r", "/abs"}, {"t", "", "a"}, {"t", "r", `a\b`}} {
		if _, err := bs.Put(ctx, k[0], k[1], k[2], bytes.NewReader([]byte("x"))); err == nil {
			t.Errorf("key %q accepted", k)
		}
		if _, err := bs.Open(ctx, k[0], k[1], k[2]); err == nil {
			t.Errorf("open %q accepted", k)
		}
	}
	// Nested ids (used for upload chunks) are fine
	if _, err := bs.Put(ctx, "t", "r", "upload-1/chunk-0", bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
}

// Another server that shares the disks may replace a blob while it is opened.
func TestOpenWhileAnotherServerReplaces(t *testing.T) {
	dir := t.TempDir()
	open := func() *BlobStorage {
		bs, err := NewBlobStorage(StorageConfig{BasePath: dir, DataShards: 2, ParityShards: 1})
		if err != nil {
			t.Fatal(err)
		}
		return bs
	}
	a, b := open(), open()
	ctx := context.Background()
	put := func() {
		if _, err := a.Put(ctx, "t", "r", "f", strings.NewReader("content")); err != nil {
			t.Error(err)
		}
	}
	put()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 300 {
			put()
		}
	}()
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				obj, err := b.Open(ctx, "t", "r", "f")
				if err != nil {
					t.Error(err)
					return
				}
				if got, err := io.ReadAll(obj); err != nil || string(got) != "content" {
					t.Errorf("%q %v", got, err)
				}
				obj.Close()
			}
		})
	}
	wg.Wait()
}
