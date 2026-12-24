package artifactdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/storage"
)

func newStore(t *testing.T, encrypted bool) (*Store, string) {
	t.Helper()
	base := t.TempDir()
	blobs, err := storage.NewBlobStorage(storage.StorageConfig{BasePath: base, DataShards: 4, ParityShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	return &Store{Blobs: blobs, Encrypt: encrypted, Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), KMSKeyID: "k"}, base
}

// viaDatabase round-trips the artifact's JSON fields the way PostgreSQL JSONB does.
func viaDatabase(t *testing.T, a *models.Artifact) *models.Artifact {
	t.Helper()
	out := *a
	for _, m := range []*map[string]interface{}{&out.Metadata, &out.EncryptionMetadata} {
		raw, _ := json.Marshal(*m)
		*m = nil
		if err := json.Unmarshal(raw, m); err != nil {
			t.Fatal(err)
		}
	}
	return &out
}

func write(t *testing.T, s *Store, data []byte) *models.Artifact {
	t.Helper()
	a := &models.Artifact{ID: uuid.New(), TenantID: uuid.New(), RepositoryID: uuid.New(), Name: "app", Version: "1.0"}
	st, err := s.Write(context.Background(), a.TenantID, a.RepositoryID, "app-1.0", bytes.NewReader(data), uuid.Nil)
	if err != nil {
		t.Fatal(err)
	}
	st.Apply(a)
	return viaDatabase(t, a)
}

func readAll(t *testing.T, s *Store, a *models.Artifact) []byte {
	t.Helper()
	r, err := s.Open(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPlainAndEncryptedRoundTrip(t *testing.T) {
	data := make([]byte, 200_003)
	rand.New(rand.NewSource(1)).Read(data)
	sum := sha256.Sum256(data)
	for _, enc := range []bool{false, true} {
		s, base := newStore(t, enc)
		a := write(t, s, data)
		if a.Size != int64(len(data)) || a.Checksum != "sha256:"+hex.EncodeToString(sum[:]) {
			t.Fatalf("encrypted=%v: size %d checksum %s", enc, a.Size, a.Checksum)
		}
		if a.Encrypted != enc || (enc && a.EncryptionAlgorithm != encrypt.StreamAlgorithm) {
			t.Fatalf("encrypted=%v: artifact fields %v %q", enc, a.Encrypted, a.EncryptionAlgorithm)
		}
		if got := readAll(t, s, a); !bytes.Equal(got, data) {
			t.Fatalf("encrypted=%v: round trip failed", enc)
		}
		// Encrypted content never reaches the disk in the clear
		leaked := false
		filepath.Walk(base, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				raw, _ := os.ReadFile(p)
				leaked = leaked || bytes.Contains(raw, data[1000:1064])
			}
			return nil
		})
		if leaked != !enc {
			t.Fatalf("encrypted=%v: plaintext on disk = %v", enc, leaked)
		}
	}
}

// Artifacts encrypted by the earlier whole-file scheme stay downloadable.
func TestLegacyEncryptedArtifactReadable(t *testing.T) {
	s, _ := newStore(t, false)
	plain := []byte("encrypted by the previous release")
	a := &models.Artifact{TenantID: uuid.New(), RepositoryID: uuid.New(), Metadata: map[string]interface{}{"storage_id": "old"}}
	enc, err := s.Encryption.EncryptArtifact(a.TenantID.String(), plain, "k")
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs.Put(context.Background(), a.TenantID.String(), a.RepositoryID.String(), "old", bytes.NewReader(enc.Ciphertext))
	a.Encrypted, a.EncryptedDEK, a.EncryptionAlgorithm = true, enc.EncryptedDEK, enc.Algorithm
	a.EncryptionMetadata = map[string]interface{}{"nonce": base64.StdEncoding.EncodeToString(enc.Nonce)}
	if got := readAll(t, s, viaDatabase(t, a)); !bytes.Equal(got, plain) {
		t.Fatalf("legacy: %q", got)
	}
}

// Downloads answer Range requests from the encrypted store.
func TestServeContentRanges(t *testing.T) {
	s, _ := newStore(t, true)
	data := make([]byte, 500_000)
	rand.New(rand.NewSource(2)).Read(data)
	a := write(t, s, data)
	serve := func(rng string) *httptest.ResponseRecorder {
		r, err := s.Open(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		req := httptest.NewRequest("GET", "/x", nil)
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		w := httptest.NewRecorder()
		http.ServeContent(w, req, "app.bin", time.Time{}, r)
		return w
	}
	if w := serve("bytes=250000-250099"); w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), data[250000:250100]) {
		t.Fatalf("range: %d", w.Code)
	}
	if w := serve(""); w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), data) || w.Header().Get("Content-Length") != fmt.Sprint(len(data)) {
		t.Fatalf("full: %d", w.Code)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	s, base := newStore(t, true)
	data := bytes.Repeat([]byte("x"), 100_000)
	a := write(t, s, data)
	// Rewrite the stored ciphertext with one bit flipped (as an attacker with disk access could)
	r, _ := s.Blobs.Open(context.Background(), a.TenantID.String(), a.RepositoryID.String(), StorageID(a))
	ct, _ := io.ReadAll(r)
	r.Close()
	ct[70_000] ^= 1
	s.Blobs.Put(context.Background(), a.TenantID.String(), a.RepositoryID.String(), StorageID(a), bytes.NewReader(ct))
	_ = base
	rd, err := s.Open(context.Background(), a)
	if err == nil {
		_, err = io.ReadAll(rd)
		rd.Close()
	}
	if err == nil {
		t.Fatal("tampered ciphertext was served")
	}
}

func TestMissingDataIsNotFound(t *testing.T) {
	s, _ := newStore(t, false)
	a := &models.Artifact{TenantID: uuid.New(), RepositoryID: uuid.New(), Metadata: map[string]interface{}{"storage_id": "nope"}}
	if _, err := s.Open(context.Background(), a); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

// Encrypted write + read of 64 MiB stays within a few MiB of allocations.
func TestEncryptedStreamingMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("streams 64 MiB")
	}
	s, _ := newStore(t, true)
	const size = 64 << 20
	ctx := context.Background()
	a := &models.Artifact{TenantID: uuid.New(), RepositoryID: uuid.New()}
	alloc := func(fn func()) uint64 {
		runtime.GC()
		var x, y runtime.MemStats
		runtime.ReadMemStats(&x)
		fn()
		runtime.ReadMemStats(&y)
		return y.TotalAlloc - x.TotalAlloc
	}
	var st *Stored
	up := alloc(func() {
		var err error
		st, err = s.Write(ctx, a.TenantID, a.RepositoryID, "big", io.LimitReader(rand.New(rand.NewSource(3)), size), uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
	})
	st.Apply(a)
	a = viaDatabase(t, a)
	down := alloc(func() {
		r, err := s.Open(ctx, a)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		io.Copy(h, r)
		r.Close()
		if "sha256:"+hex.EncodeToString(h.Sum(nil)) != a.Checksum {
			t.Fatal("checksum mismatch")
		}
	})
	t.Logf("allocated: write %d KiB, read %d KiB for %d MiB encrypted", up>>10, down>>10, size>>20)
	if up > 12<<20 || down > 12<<20 {
		t.Fatalf("not streaming: %d / %d MiB", up>>20, down>>20)
	}
}
