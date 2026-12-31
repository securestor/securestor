package replicate

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/securestor/securestor/internal/replicate/receipt"
)

// versionedS3 is a bucket that keeps deleted files as older versions.
type versionedS3 struct {
	mu       sync.Mutex
	versions []struct {
		key    string
		id     int
		marker bool
	}
	next      int
	refuse    string // error code for listing versions
	status    string // answer to GetBucketVersioning
	locked    bool   // versions cannot be deleted
	forgetful bool   // says yes to deletes and keeps the file
}

func (b *versionedS3) add(key string, marker bool) {
	b.next++
	b.versions = append(b.versions, struct {
		key    string
		id     int
		marker bool
	}{key, b.next, marker})
}

func (b *versionedS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fail := func(code string) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<Error><Code>%s</Code></Error>`, code)
	}
	esc := func(s string) string { var sb strings.Builder; _ = xml.EscapeText(&sb, []byte(s)); return sb.String() }
	_, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodPut:
		_, _ = io.Copy(io.Discard, r.Body)
		b.add(key, false)
	case r.Method == http.MethodDelete && q.Get("versionId") != "":
		if b.locked {
			fail("AccessDenied")
			return
		}
		for i, v := range b.versions {
			if v.key == key && fmt.Sprint(v.id) == q.Get("versionId") {
				b.versions = append(b.versions[:i:i], b.versions[i+1:]...)
				break
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete:
		if !b.forgetful {
			b.add(key, true)
		}
		w.WriteHeader(http.StatusNoContent)
	case q.Has("versioning"):
		fmt.Fprintf(w, `<VersioningConfiguration>%s</VersioningConfiguration>`, b.status)
	case q.Has("versions"):
		if b.refuse != "" {
			fail(b.refuse)
			return
		}
		fmt.Fprint(w, `<ListVersionsResult><IsTruncated>false</IsTruncated>`)
		for _, v := range b.versions {
			if strings.HasPrefix(v.key, q.Get("prefix")) {
				el := "Version"
				if v.marker {
					el = "DeleteMarker"
				}
				fmt.Fprintf(w, `<%s><Key>%s</Key><VersionId>%d</VersionId></%s>`, el, esc(v.key), v.id, el)
			}
		}
		fmt.Fprint(w, `</ListVersionsResult>`)
	default:
		latest := map[string]bool{}
		for _, v := range b.versions {
			latest[v.key] = !v.marker
		}
		fmt.Fprint(w, `<ListBucketResult><IsTruncated>false</IsTruncated>`)
		for k, live := range latest {
			if live && strings.HasPrefix(k, q.Get("prefix")) {
				fmt.Fprintf(w, `<Contents><Key>%s</Key></Contents>`, esc(k))
			}
		}
		fmt.Fprint(w, `</ListBucketResult>`)
	}
}

func TestRecallFromAVersionedBucket(t *testing.T) {
	setup := func(t *testing.T) (*versionedS3, StorageNode) {
		b := &versionedS3{}
		srv := httptest.NewServer(b)
		t.Cleanup(srv.Close)
		for _, k := range []string{"pre/repo/a", "pre/repo/a", "pre/repo/b & c", "pre/repo-2/x", "other/repo/a"} {
			b.add(k, false)
		}
		return b, StorageNode{NodeType: "s3", S3Endpoint: srv.URL, S3Bucket: "b", S3Region: "us-east-1", S3AccessKey: "k", S3SecretKey: "s", S3PathPrefix: "pre"}
	}

	t.Run("older versions go too", func(t *testing.T) {
		b, n := setup(t)
		var got receipt.Target
		if err := n.recallBucket(context.Background(), []string{"repo"}, &got); err != nil {
			t.Fatal(err)
		}
		if got.FilesRemoved != 2 || got.VersionsRemoved != 3 || got.OlderVersions != receipt.VersionsNone {
			t.Errorf("%+v", got)
		}
		if len(b.versions) != 2 {
			t.Errorf("wrong files left: %+v", b.versions)
		}
	})
	t.Run("versions that cannot be deleted are an error", func(t *testing.T) {
		b, n := setup(t)
		b.locked = true
		if err := n.recallBucket(context.Background(), []string{"repo"}, &receipt.Target{}); err == nil || !strings.Contains(err.Error(), "older versions") {
			t.Errorf("%v", err)
		}
	})
	t.Run("a delete that did nothing is noticed", func(t *testing.T) {
		b, n := setup(t)
		b.forgetful, b.refuse = true, "NotImplemented"
		if err := n.recallBucket(context.Background(), []string{"repo"}, &receipt.Target{}); err == nil || !strings.Contains(err.Error(), "still there") {
			t.Errorf("%v", err)
		}
	})
	t.Run("versions that are not shown are not claimed to be gone", func(t *testing.T) {
		b, n := setup(t)
		b.refuse, b.status = "AccessDenied", "<Status>Enabled</Status>"
		var got receipt.Target
		if err := n.recallBucket(context.Background(), []string{"repo"}, &got); err != nil || got.OlderVersions != receipt.VersionsNotChecked {
			t.Errorf("%v %+v", err, got)
		}
		b.status = "" // never had versioning
		got = receipt.Target{}
		if err := n.recallBucket(context.Background(), []string{"repo"}, &got); err != nil || got.OlderVersions != receipt.VersionsNone {
			t.Errorf("%v %+v", err, got)
		}
	})
}

func TestAddressHasNoCredentials(t *testing.T) {
	n := StorageNode{S3Endpoint: "https://user:pw@s3.example.com/x?y=z", S3Bucket: "b", S3PathPrefix: "/a//b/"}
	if got := n.address(); got != "https://s3.example.com/b/a/b" {
		t.Error(got)
	}
	if got := (StorageNode{S3Bucket: "b"}).address(); got != "s3/b" {
		t.Error(got)
	}
}
