package storage

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// testObjectStoreContract is what every ObjectStore must do.
func testObjectStoreContract(t *testing.T, s ObjectStore, big int) {
	ctx := context.Background()
	base := "contract-" + uuid.NewString()[:8] + "/"
	t.Cleanup(func() {
		_ = s.List(context.Background(), base, func(k string, _ int64) error { return s.Delete(context.Background(), k) })
	})

	if _, err := s.Size(ctx, base+"missing"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("Size of a missing key: %v, want ErrObjectNotFound", err)
	}
	if _, err := s.Get(ctx, base+"missing", 0, -1); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("Get of a missing key: %v, want ErrObjectNotFound", err)
	}
	if err := s.Delete(ctx, base+"missing"); err != nil {
		t.Fatalf("Delete of a missing key: %v", err)
	}

	for _, n := range []int{0, 1, 4096, big} {
		key := fmt.Sprintf("%sobj-%d", base, n)
		data := randomBytes(t, n)
		if err := s.Put(ctx, key, bytes.NewReader(data)); err != nil {
			t.Fatalf("Put %d bytes: %v", n, err)
		}
		if size, err := s.Size(ctx, key); err != nil || size != int64(n) {
			t.Fatalf("Size = %d, %v; want %d", size, err, n)
		}
		rc, err := s.Get(ctx, key, 0, -1)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(rc)
		rc.Close()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("Get of %d bytes returned %d bytes (%v)", n, len(got), err)
		}
		if n > 10 {
			rc, err := s.Get(ctx, key, 3, 5)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := io.ReadAll(rc)
			rc.Close()
			if !bytes.Equal(got, data[3:8]) {
				t.Fatalf("ranged Get returned %x, want %x", got, data[3:8])
			}
			rc, err = s.Get(ctx, key, int64(n-4), -1)
			if err != nil {
				t.Fatal(err)
			}
			got, _ = io.ReadAll(rc)
			rc.Close()
			if !bytes.Equal(got, data[n-4:]) {
				t.Fatal("open-ended ranged Get returned the wrong tail")
			}
		}
	}

	// Replace, list in order, delete.
	if err := s.Put(ctx, base+"obj-1", strings.NewReader("replaced")); err != nil {
		t.Fatal(err)
	}
	rc, err := s.Get(ctx, base+"obj-1", 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if string(got) != "replaced" {
		t.Fatalf("after replace got %q", got)
	}
	var keys []string
	if err := s.List(ctx, base, func(k string, _ int64) error { keys = append(keys, k); return nil }); err != nil {
		t.Fatal(err)
	}
	if !sort.StringsAreSorted(keys) || len(keys) != 4 {
		t.Fatalf("List returned %v", keys)
	}
	if err := s.Delete(ctx, base+"obj-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Size(ctx, base+"obj-1"); !errors.Is(err, ErrObjectNotFound) {
		t.Fatalf("deleted key still there: %v", err)
	}
}

func TestMemStoreMeetsTheContract(t *testing.T) {
	testObjectStoreContract(t, NewMemoryStore(), 1<<20)
}

// The S3 driver against a real S3 API. CI runs Versity S3 Gateway:
//
//	TEST_S3_ENDPOINT=http://localhost:9000 TEST_S3_BUCKET=securestor-test \
//	AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... go test ./internal/storage -run S3
func TestS3StoreMeetsTheContract(t *testing.T) {
	endpoint, bucket := os.Getenv("TEST_S3_ENDPOINT"), os.Getenv("TEST_S3_BUCKET")
	if endpoint == "" || bucket == "" {
		t.Skip("TEST_S3_ENDPOINT and TEST_S3_BUCKET not set")
	}
	s, err := NewObjectStore(context.Background(), ObjectStoreConfig{
		Backend: "s3", Bucket: bucket, Prefix: "storage-test", Region: "us-east-1",
		Endpoint: endpoint, ForcePathStyle: true, PartSizeMB: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 12 MiB with 5 MiB parts exercises the multipart path, including a short last part.
	testObjectStoreContract(t, s, 12<<20)
}

// Stores such as older MinIO, Ceph or R2 refuse the checksum headers and the
// chunked encoding that the AWS SDK adds to uploads unless told otherwise.
func TestS3UploadsCarryNoSDKChecksums(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	var uploads int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, value := range r.Header {
			if n := strings.ToLower(name); strings.Contains(n, "checksum") || n == "x-amz-trailer" ||
				(n == "content-encoding" && strings.Contains(value[0], "aws-chunked")) {
				t.Errorf("%s %s sends %s: %s", r.Method, r.URL, name, value)
			}
		}
		_, _ = io.Copy(io.Discard, r.Body)
		switch {
		case r.Method == http.MethodPut:
			uploads++
			w.Header().Set("ETag", `"e"`)
		case r.URL.Query().Has("uploads"):
			_, _ = io.WriteString(w, `<InitiateMultipartUploadResult><UploadId>1</UploadId></InitiateMultipartUploadResult>`)
		default:
			_, _ = io.WriteString(w, `<CompleteMultipartUploadResult><ETag>e</ETag></CompleteMultipartUploadResult>`)
		}
	}))
	defer srv.Close()
	s, err := NewObjectStore(context.Background(), ObjectStoreConfig{
		Backend: "s3", Bucket: "b", Region: "us-east-1", Endpoint: srv.URL, ForcePathStyle: true, PartSizeMB: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, size := range map[string]int{"small": 10, "large": 6 << 20} {
		if err := s.Put(context.Background(), key, bytes.NewReader(make([]byte, size))); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	if uploads != 3 { // one, and two parts
		t.Fatalf("%d uploads", uploads)
	}
}

func TestObjectStoreConfig(t *testing.T) {
	if (ObjectStoreConfig{}).Enabled() || (ObjectStoreConfig{Backend: "local"}).Enabled() {
		t.Fatal("local disk reported as an object store")
	}
	ctx := context.Background()
	if _, err := NewObjectStore(ctx, ObjectStoreConfig{Backend: "s3"}); err == nil {
		t.Fatal("missing bucket accepted")
	}
	if _, err := NewObjectStore(ctx, ObjectStoreConfig{Backend: "ftp", Bucket: "b"}); err == nil {
		t.Fatal("unknown backend accepted")
	}
	if _, err := NewObjectStore(ctx, ObjectStoreConfig{Backend: "s3", Bucket: "b", PartSizeMB: 1}); err == nil {
		t.Fatal("part size below the S3 minimum accepted")
	}
	if _, err := NewObjectStore(ctx, ObjectStoreConfig{Backend: "azure", Bucket: "b"}); err == nil {
		t.Fatal("azure without an account URL accepted")
	}
	if got := httpRange(10, -1); got != "bytes=10-" {
		t.Fatalf("open range = %q", got)
	}
	if got := httpRange(10, 5); got != "bytes=10-14" {
		t.Fatalf("range = %q", got)
	}
}

func newObjectBlobStorage(t *testing.T, store ObjectStore) *BlobStorage {
	t.Helper()
	bs, err := NewBlobStorage(StorageConfig{BasePath: t.TempDir(), DataShards: 4, ParityShards: 2, Objects: store})
	if err != nil {
		t.Fatal(err)
	}
	return bs
}

func TestObjectBlobsRoundTrip(t *testing.T) {
	store := NewMemoryStore()
	bs := newObjectBlobStorage(t, store)
	ctx := context.Background()
	data := randomBytes(t, 3<<20+17)

	res, err := bs.Put(ctx, "t1", "r1", "a1", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if res.Size != int64(len(data)) {
		t.Fatalf("size %d", res.Size)
	}
	if bs.Layout().ObjectStore != "mem://" || bs.ObjectStoreName() != "mem://" {
		t.Fatal("layout does not name the object store")
	}

	obj, err := bs.Open(ctx, "t1", "r1", "a1")
	if err != nil {
		t.Fatal(err)
	}
	store.Gets = 0
	got, err := io.ReadAll(obj)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
	if store.Gets != 1 {
		t.Fatalf("sequential read used %d requests, want 1", store.Gets)
	}
	// Random access and seeking.
	buf := make([]byte, 100)
	if _, err := obj.ReadAt(buf, 1<<20); err != nil || !bytes.Equal(buf, data[1<<20:1<<20+100]) {
		t.Fatalf("ReadAt: %v", err)
	}
	if n, err := obj.ReadAt(buf, int64(len(data)-10)); n != 10 || err != io.EOF {
		t.Fatalf("ReadAt at the end: %d, %v", n, err)
	}
	if _, err := obj.Seek(-5, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	tail, _ := io.ReadAll(obj)
	if !bytes.Equal(tail, data[len(data)-5:]) {
		t.Fatal("seek and read returned the wrong tail")
	}
	obj.Close()

	meta, err := bs.GetMetadata(ctx, "t1", "r1", "a1")
	if err != nil || meta.Format != FormatObject || meta.OriginalSize != len(data) || meta.Checksum != res.SHA256 {
		t.Fatalf("metadata %+v, %v", meta, err)
	}
	if ok, bad, err := bs.VerifyIntegrity(ctx, "t1", "r1", "a1"); !ok || bad != nil || err != nil {
		t.Fatalf("verify: %v %v %v", ok, bad, err)
	}
}

func TestObjectBlobsReplaceAndDelete(t *testing.T) {
	store := NewMemoryStore()
	bs := newObjectBlobStorage(t, store)
	ctx := context.Background()
	if _, err := bs.Put(ctx, "t", "r", "a", strings.NewReader("first")); err != nil {
		t.Fatal(err)
	}
	// A reader opened before the replace keeps a consistent view until the
	// old generation is gone, and new readers get the new bytes.
	if _, err := bs.Put(ctx, "t", "r", "a", strings.NewReader("second version")); err != nil {
		t.Fatal(err)
	}
	b, err := bs.DownloadArtifact(ctx, "t", "r", "a")
	if err != nil || string(b) != "second version" {
		t.Fatalf("after replace: %q %v", b, err)
	}
	var data int
	_ = store.List(ctx, "blobs/t/r/a/", func(k string, _ int64) error {
		if strings.Contains(k, "/data-") {
			data++
		}
		return nil
	})
	if data != 1 {
		t.Fatalf("%d data generations left after replace, want 1", data)
	}
	// A blob whose id extends this one (upload chunks) survives its deletion.
	if _, err := bs.Put(ctx, "t", "r", "a/chunk-0", strings.NewReader("chunk")); err != nil {
		t.Fatal(err)
	}
	if err := bs.DeleteArtifact(ctx, "t", "r", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.Open(ctx, "t", "r", "a"); !errors.Is(err, ErrBlobNotFound) {
		t.Fatalf("deleted blob opened: %v", err)
	}
	if b, err := bs.DownloadArtifact(ctx, "t", "r", "a/chunk-0"); err != nil || string(b) != "chunk" {
		t.Fatalf("nested blob lost: %q %v", b, err)
	}
	stats, err := bs.GetStorageStats(ctx)
	if err != nil || stats.ArtifactCount != 1 || stats.TotalSize != 5 {
		t.Fatalf("stats %+v %v", stats, err)
	}
}

func TestObjectBlobsDetectCorruption(t *testing.T) {
	store := NewMemoryStore()
	bs := newObjectBlobStorage(t, store)
	ctx := context.Background()
	if _, err := bs.Put(ctx, "t", "r", "a", strings.NewReader("trusted content")); err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	for k, v := range store.objs {
		if strings.Contains(k, "/data-") {
			v[0] ^= 0xff
		}
	}
	store.mu.Unlock()
	if ok, bad, _ := bs.VerifyIntegrity(ctx, "t", "r", "a"); ok || len(bad) != 1 {
		t.Fatal("corrupted object passed verification")
	}
	if _, err := bs.DownloadArtifact(ctx, "t", "r", "a"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("corrupted object served without a checksum error: %v", err)
	}
}

func TestObjectBlobsFailedUploadLeavesOldBlob(t *testing.T) {
	store := NewMemoryStore()
	bs := newObjectBlobStorage(t, store)
	ctx := context.Background()
	if _, err := bs.Put(ctx, "t", "r", "a", strings.NewReader("good")); err != nil {
		t.Fatal(err)
	}
	broken := io.MultiReader(strings.NewReader("partial"), errReader{})
	if _, err := bs.Put(ctx, "t", "r", "a", broken); err == nil {
		t.Fatal("failed upload reported success")
	}
	if b, err := bs.DownloadArtifact(ctx, "t", "r", "a"); err != nil || string(b) != "good" {
		t.Fatalf("old blob damaged by a failed upload: %q %v", b, err)
	}
}
