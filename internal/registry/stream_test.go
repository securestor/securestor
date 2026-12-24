package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/storage"
)

// Encrypted layers can be pulled in ranges (resumed pulls), and HEAD reports
// the plaintext size without decrypting anything.
func TestEncryptedBlobRangeRequests(t *testing.T) {
	f := newFixture(t)
	f.svc.Sealer = testSealer()
	layer := make([]byte, 300_000) // several encryption segments
	rand.New(rand.NewSource(1)).Read(layer)
	d := f.pushBlob("app", layer)

	w := f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil, "Range", "bytes=100000-200009"), http.StatusPartialContent)
	if !bytes.Equal(w.Body.Bytes(), layer[100000:200010]) {
		t.Fatal("range returned wrong bytes")
	}
	if w.Header().Get("Content-Range") != fmt.Sprintf("bytes 100000-200009/%d", len(layer)) {
		t.Fatalf("Content-Range %q", w.Header().Get("Content-Range"))
	}
	w = f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil, "Range", "bytes=-10"), http.StatusPartialContent)
	if !bytes.Equal(w.Body.Bytes(), layer[len(layer)-10:]) {
		t.Fatal("suffix range wrong")
	}
	h := f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusOK)
	if h.Header().Get("Content-Length") != fmt.Sprint(len(layer)) || h.Body.Len() != 0 {
		t.Fatalf("HEAD: length %q body %d", h.Header().Get("Content-Length"), h.Body.Len())
	}
	if h.Header().Get("Docker-Content-Digest") != d {
		t.Fatal("digest header missing")
	}
}

// Blobs sealed by the earlier whole-blob format (SSREG1) are still served.
func TestLegacySealedBlobsReadable(t *testing.T) {
	f := newFixture(t)
	s := testSealer()
	f.svc.Sealer = s
	plain := []byte("layer sealed by the previous release")
	enc, err := s.Encryption.EncryptArtifact(f.tenantA.String(), plain, s.KMSKeyID)
	if err != nil {
		t.Fatal(err)
	}
	hdr, _ := packHeader(sealMagic, sealHeader{EncryptedDEK: enc.EncryptedDEK, Nonce: enc.Nonce, Algorithm: enc.Algorithm, KeyVersion: enc.KeyVersion, Size: int64(len(plain))})
	digest := sha256Digest(plain)
	repo := f.mem.repos[0]
	f.mem.PutBlob(context.Background(), repo, blobID(digest), bytes.NewReader(append(hdr, enc.Ciphertext...)))

	if got := f.expect(f.do("GET", "/v2/containers/app/blobs/"+digest, "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, plain) {
		t.Fatalf("legacy sealed blob: %q", got)
	}
	if n := f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+digest, "key-a:ro", nil), http.StatusOK).Header().Get("Content-Length"); n != fmt.Sprint(len(plain)) {
		t.Fatalf("legacy sealed size %s", n)
	}
}

// A digest mismatch stores nothing.
func TestDigestMismatchStoresNothing(t *testing.T) {
	f := newFixture(t)
	w := f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted)
	loc := w.Header().Get("Location")
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader([]byte("real content"))), http.StatusAccepted)
	wrong := sha256Digest([]byte("something else"))
	f.expect(f.do("PUT", loc+"?digest="+wrong, "key-a:rw", nil), http.StatusBadRequest)
	f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/?digest="+wrong, "key-a:rw", bytes.NewReader([]byte("x"))), http.StatusBadRequest)
	if len(f.mem.blobs) != 0 {
		t.Fatalf("stored %d blobs for mismatched digests", len(f.mem.blobs))
	}
}

// End to end on the real erasure-coded store with encryption: a 48 MiB layer
// is pushed and pulled without the server holding it in memory.
func TestLargeEncryptedLayerStreamsThroughErasureStore(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 48 MiB")
	}
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: t.TempDir(), DataShards: 6, ParityShards: 3})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	f.svc.Backend = &blobBackend{memBackend: f.mem, blobs: blobs}
	f.svc.Sealer = &EnvelopeSealer{Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), KMSKeyID: "k"}
	f.svc.MaxBlobBytes = 64 << 20

	const size = 48 << 20
	h := sha256.New()
	io.Copy(h, io.LimitReader(rand.New(rand.NewSource(5)), size))
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))

	alloc := func(fn func()) uint64 {
		runtime.GC()
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		fn()
		runtime.ReadMemStats(&b)
		return b.TotalAlloc - a.TotalAlloc
	}
	push := alloc(func() {
		body := io.LimitReader(rand.New(rand.NewSource(5)), size)
		f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/?digest="+digest, "key-a:rw", body), http.StatusCreated)
	})
	var pulled hashCounter
	pull := alloc(func() {
		req := httptest.NewRequest("GET", "/v2/containers/app/blobs/"+digest, nil)
		req.SetBasicAuth("ci", "key-a:ro")
		w := &streamRecorder{header: http.Header{}, body: &pulled}
		f.router.ServeHTTP(w, req)
		if w.code != http.StatusOK {
			t.Fatalf("pull status %d", w.code)
		}
	})
	if got := "sha256:" + hex.EncodeToString(pulled.h.Sum(nil)); got != digest || pulled.n != size {
		t.Fatalf("pulled %d bytes, digest %s", pulled.n, got)
	}
	t.Logf("allocated: push %d KiB, pull %d KiB for a %d MiB encrypted layer", push>>10, pull>>10, size>>20)
	if push > 16<<20 || pull > 16<<20 {
		t.Fatalf("not streaming: push %d MiB, pull %d MiB", push>>20, pull>>20)
	}
}

// blobBackend is the memory backend with blobs in the real erasure-coded store.
type blobBackend struct {
	*memBackend
	blobs *storage.BlobStorage
}

func (b *blobBackend) PutBlob(ctx context.Context, repo *models.Repository, id string, r io.Reader) error {
	_, err := b.blobs.Put(ctx, repo.TenantID.String(), repo.ID.String(), id, r)
	return err
}

func (b *blobBackend) OpenBlob(ctx context.Context, repo *models.Repository, id string) (Blob, error) {
	return (&SQLBackend{Blobs: b.blobs}).OpenBlob(ctx, repo, id)
}

type hashCounter struct {
	h hashWriter
	n int64
}

type hashWriter interface {
	io.Writer
	Sum([]byte) []byte
}

func (c *hashCounter) Write(p []byte) (int, error) {
	if c.h == nil {
		c.h = sha256.New()
	}
	c.n += int64(len(p))
	return c.h.Write(p)
}

// streamRecorder is a ResponseWriter that does not keep the body.
type streamRecorder struct {
	header http.Header
	code   int
	body   io.Writer
}

func (r *streamRecorder) Header() http.Header { return r.header }
func (r *streamRecorder) WriteHeader(c int) {
	if r.code == 0 {
		r.code = c
	}
}
func (r *streamRecorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.body.Write(p)
}

var _ = uuid.Nil
