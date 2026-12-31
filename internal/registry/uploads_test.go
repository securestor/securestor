package registry

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
)

// A chunked push whose requests land on different replicas completes when
// uploads are staged in the shared object store.
func TestDockerChunkedUploadAcrossReplicas(t *testing.T) {
	f := newFixture(t)
	shared := ObjectUploads{Store: storage.NewMemoryStore()}
	f.svc.Uploads = shared

	// A second replica: same backend and object store, its own empty disk.
	other := &Service{Backend: f.svc.Backend, Auth: f.svc.Auth, Gate: f.svc.Gate, Scan: f.svc.Scan,
		MaxBlobBytes: f.svc.MaxBlobBytes, Uploads: shared, UploadDir: t.TempDir()}
	r2 := gin.New()
	other.RegisterDocker(r2)
	on := func(r *gin.Engine, method, path string, body []byte, headers ...string) int {
		f.router = r
		return f.do(method, path, "key-a:rw", bytes.NewReader(body), headers...).Code
	}
	r1 := f.router

	layer := bytes.Repeat([]byte("0123456789"), 5000)
	digest := sha256Digest(layer)
	f.router = r1
	loc := f.expect(f.do("POST", "/v2/containers/team/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted).Header().Get("Location")

	if code := on(r2, "PATCH", loc, layer[:20000], "Content-Range", "0-19999"); code != http.StatusAccepted {
		t.Fatalf("first chunk on replica 2: %d", code)
	}
	if code := on(r1, "PATCH", loc, layer[20000:]); code != http.StatusAccepted {
		t.Fatalf("second chunk on replica 1: %d", code)
	}
	// Upload status from either replica reports every byte so far.
	f.router = r2
	w := f.expect(f.do("GET", loc, "key-a:rw", nil), http.StatusNoContent)
	if got := w.Header().Get("Range"); got != "0-49999" {
		t.Fatalf("Range = %q", got)
	}
	if code := on(r2, "PUT", loc+"?digest="+digest, nil); code != http.StatusCreated {
		t.Fatalf("completing on replica 2: %d", code)
	}
	f.router = r1
	got := f.expect(f.do("GET", "/v2/containers/team/app/blobs/"+digest, "key-a:ro", nil), http.StatusOK)
	if !bytes.Equal(got.Body.Bytes(), layer) {
		t.Fatal("stored layer differs from what was pushed")
	}
	// The staged parts are gone once the upload completes.
	var left int
	_ = shared.Store.List(t.Context(), "uploads/", func(string, int64) error { left++; return nil })
	if left != 0 {
		t.Fatalf("%d staged objects left after the upload completed", left)
	}
	// The finished session is unknown everywhere.
	f.expect(f.do("GET", loc, "key-a:rw", nil), http.StatusNotFound)
}

func TestObjectUploadsRejectOutOfOrderAndOversizeChunks(t *testing.T) {
	f := newFixture(t)
	f.svc.Uploads = ObjectUploads{Store: storage.NewMemoryStore()}
	loc := f.expect(f.do("POST", "/v2/containers/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted).Header().Get("Location")
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader([]byte("abc")), "Content-Range", "5-7"), http.StatusRequestedRangeNotSatisfiable)
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(make([]byte, 2<<20))), http.StatusRequestEntityTooLarge)
	f.expect(f.do("GET", loc, "key-a:rw", nil), http.StatusNotFound)
}

// With encryption on, nothing readable of an unfinished upload is in the store.
func TestObjectUploadsAreEncrypted(t *testing.T) {
	f := newFixture(t)
	store := storage.NewMemoryStore()
	f.svc.Sealer = testSealer()
	f.svc.Uploads = ObjectUploads{Store: store} // begun before encryption was on
	layer := bytes.Repeat([]byte("confidential "), 20000)
	loc := f.expect(f.do("POST", "/v2/containers/team/app/blobs/uploads/", "key-a:rw", nil), http.StatusAccepted).Header().Get("Location")
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(layer[:1000])), http.StatusAccepted)

	f.svc.Uploads = ObjectUploads{Store: store, Sealer: f.svc.Sealer}
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(layer[1000:200000]), "Content-Range", "1000-199999"), http.StatusAccepted)
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(nil)), http.StatusAccepted) // adds nothing
	f.expect(f.do("PATCH", loc, "key-a:rw", bytes.NewReader(layer[200000:])), http.StatusAccepted)
	if got := f.do("GET", loc, "key-a:rw", nil).Header().Get("Range"); got != fmt.Sprintf("0-%d", len(layer)-1) {
		t.Errorf("Range = %q", got)
	}
	sealed := 0
	_ = store.List(t.Context(), "uploads/", func(key string, _ int64) error {
		if !strings.Contains(key, "/sealed-") {
			return nil
		}
		sealed++
		rc, err := store.Get(t.Context(), key, 0, -1)
		if err != nil {
			return err
		}
		defer rc.Close()
		if b, err := io.ReadAll(rc); err != nil || bytes.Contains(b, []byte("confidential")) {
			t.Errorf("%s is readable (%v)", key, err)
		}
		return nil
	})
	if sealed != 2 {
		t.Errorf("%d encrypted parts, want 2", sealed)
	}
	digest := sha256Digest(layer)
	f.expect(f.do("PUT", loc+"?digest="+digest, "key-a:rw", nil), http.StatusCreated)
	if got := f.expect(f.do("GET", "/v2/containers/team/app/blobs/"+digest, "key-a:ro", nil), http.StatusOK); !bytes.Equal(got.Body.Bytes(), layer) {
		t.Error("the stored layer differs from what was pushed")
	}
}
