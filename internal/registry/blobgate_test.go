package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/models"
)

// Layers of an image blocked by the download policy cannot be pulled one by
// one by digest; HEAD (used by pushes) and layers shared with an allowed image
// still work.
func TestBlockedImageLayersCannotBeFetchedByDigest(t *testing.T) {
	f := newFixture(t)
	cfg := f.pushBlob("app", []byte(`{"os":"linux","app":"vulnerable"}`))
	base := f.pushBlob("app", []byte("shared base layer"))
	own := f.pushBlob("app", []byte("layer only the vulnerable image has"))
	m := imageManifestLayers(cfg, base, own)
	f.expect(f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", bytes.NewReader(m)), http.StatusCreated)

	// Before blocking, everything pulls
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+own, "key-a:ro", nil), http.StatusOK)

	f.blocked["app@v1"] = true
	f.expect(f.do("GET", "/v2/containers/app/manifests/v1", "key-a:ro", nil), http.StatusForbidden)
	for _, d := range []string{cfg, base, own} {
		w := f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusForbidden)
		if w.Header().Get("X-SecureStor-Policy") != "blocked" || !strings.Contains(w.Body.String(), "critical") {
			t.Fatalf("blob %s: %s", d, w.Body.String())
		}
		// Same repository, different image name: still blocked
		f.expect(f.do("GET", "/v2/containers/other-name/blobs/"+d, "key-a:ro", nil), http.StatusForbidden)
		// Range requests are blocked too
		f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil, "Range", "bytes=0-3"), http.StatusForbidden)
		// HEAD stays open for push existence checks
		f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusOK)
	}

	// An allowed image sharing the base layer makes that layer pullable again
	cfg2 := f.pushBlob("web", []byte(`{"os":"linux","app":"clean"}`))
	m2 := imageManifestLayers(cfg2, base)
	f.expect(f.do("PUT", "/v2/containers/web/manifests/v1", "key-a:rw", bytes.NewReader(m2)), http.StatusCreated)
	f.expect(f.do("GET", "/v2/containers/web/blobs/"+base, "key-a:ro", nil), http.StatusOK)
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+own, "key-a:ro", nil), http.StatusForbidden)

	// A blob no image references yet (mid-push) is served
	orphan := f.pushBlob("app", []byte("uploaded, manifest not pushed yet"))
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+orphan, "key-a:ro", nil), http.StatusOK)

	// Unblocking restores pulls
	delete(f.blocked, "app@v1")
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+own, "key-a:ro", nil), http.StatusOK)
}

type failingLookup struct{ *memBackend }

func (failingLookup) ImagesUsingBlob(context.Context, *models.Repository, string) ([]*models.Artifact, error) {
	return nil, errors.New("database unavailable")
}

// If the policy cannot be evaluated the layer is not served.
func TestBlobGateFailsClosed(t *testing.T) {
	f := newFixture(t)
	d := f.pushBlob("app", []byte("layer"))
	f.svc.Backend = failingLookup{f.mem}
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusForbidden)
	// With no download policy configured, blobs are served as before
	f.svc.Gate = nil
	f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusOK)
}

func imageManifestLayers(config string, layers ...string) []byte {
	var ls []descriptor
	for _, l := range layers {
		ls = append(ls, descriptor{MediaType: "application/vnd.oci.image.layer.v1.tar+gzip", Digest: l, Size: 1})
	}
	m := manifestDoc{SchemaVersion: 2, MediaType: mtOCIManifest, Config: &descriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: config, Size: 1}, Layers: ls}
	b, _ := json.Marshal(m)
	return b
}
