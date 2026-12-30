package registry

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
)

func testSealer() *EnvelopeSealer {
	return &EnvelopeSealer{Encryption: encrypt.NewEncryptionService(encrypt.NewMockKMSClient()), KMSKeyID: "test-key"}
}

func TestSealRoundTripAndTenantBinding(t *testing.T) {
	s := testSealer()
	ctx := context.Background()
	tenant := uuid.New()
	plain := []byte("secret layer")
	r, err := s.SealStream(ctx, tenant, bytes.NewReader(plain))
	if err != nil {
		t.Fatal(err)
	}
	sealed, _ := io.ReadAll(r)
	if !isSealed(sealed) || !bytes.HasPrefix(sealed, []byte(sealMagicV2)) || bytes.Contains(sealed, plain) {
		t.Fatal("sealed blob layout is wrong")
	}
	open := func(tenant uuid.UUID, sealed []byte) ([]byte, error) {
		h, err := parseHeader(sealed)
		if err != nil {
			return nil, err
		}
		ct := sealed[sealHeaderSize:]
		ra, n, err := s.OpenStream(ctx, tenant, h, bytes.NewReader(ct), int64(len(ct)))
		if err != nil {
			return nil, err
		}
		return io.ReadAll(io.NewSectionReader(ra, 0, n))
	}
	got, err := open(tenant, sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %v", err)
	}
	if _, err := open(uuid.New(), sealed); err == nil {
		t.Fatal("another tenant decrypted the blob")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := open(tenant, sealed); err == nil {
		t.Fatal("tampering not detected")
	}
}

// End to end: pushes are stored encrypted, pulls and scans see plaintext.
func TestRegistryStoresEncrypted(t *testing.T) {
	f := newFixture(t)
	f.svc.Sealer = testSealer()

	layer := []byte("plaintext-layer-content")
	cfg := f.pushBlob("app", []byte(`{"os":"linux"}`))
	layerD := f.pushBlob("app", layer)
	manifest := imageManifest(cfg, layerD, 14, len(layer))
	f.expect(f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", bytes.NewReader(manifest)), http.StatusCreated)

	for k, v := range f.mem.blobs {
		if !isSealed(v) {
			t.Fatalf("blob %s stored unencrypted", k)
		}
		if bytes.Contains(v, layer) {
			t.Fatalf("plaintext visible in %s", k)
		}
	}
	w := f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+layerD, "key-a:ro", nil), http.StatusOK)
	if w.Header().Get("Content-Length") != "23" {
		t.Fatalf("HEAD size %q, want plaintext size", w.Header().Get("Content-Length"))
	}
	if got := f.expect(f.do("GET", "/v2/containers/app/blobs/"+layerD, "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, layer) {
		t.Fatal("pull returned ciphertext")
	}
	if got := f.expect(f.do("GET", "/v2/containers/app/manifests/v1", "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, manifest) {
		t.Fatal("manifest not decrypted")
	}

	// npm tarballs are encrypted too, and the scan source decrypts them
	f.expect(f.do("PUT", "/npm/js/lib", "key-a:rw", bytes.NewReader(npmPublishBody("lib", "1.0.0", testTGZ("npm-tarball"), nil))), http.StatusCreated)
	npmArtifact := f.scanned[len(f.scanned)-1]
	data, ok, err := scanSource(f.svc, npmArtifact)
	if err != nil || !ok || string(data) != string(testTGZ("npm-tarball")) {
		t.Fatalf("scan source: %q ok=%v err=%v", data, ok, err)
	}
	if !strings.Contains(string(f.expect(f.do("GET", "/npm/js/lib/-/lib-1.0.0.tgz", "key-a:ro", nil), http.StatusOK).Body.Bytes()), string(testTGZ("npm-tarball"))) {
		t.Fatal("tarball not decrypted")
	}
}

func TestPlainBlobsStillReadable(t *testing.T) {
	f := newFixture(t)
	layer := []byte("pushed before encryption was enabled")
	d := f.pushBlob("app", layer)
	f.svc.Sealer = testSealer()
	if got := f.expect(f.do("GET", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusOK).Body.Bytes(); !bytes.Equal(got, layer) {
		t.Fatal("legacy blob unreadable")
	}
	if w := f.expect(f.do("HEAD", "/v2/containers/app/blobs/"+d, "key-a:ro", nil), http.StatusOK); w.Header().Get("Content-Length") != "36" {
		t.Fatalf("legacy size %q", w.Header().Get("Content-Length"))
	}
}

func TestSecrets(t *testing.T) {
	ctx, tenant, plain := context.Background(), uuid.New(), []byte("a private key")
	for name, s := range map[string]Secrets{"encrypted": {Sealer: testSealer()}, "encryption off": {}} {
		stored, err := s.Seal(ctx, tenant, plain)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(stored, plain) != (s.Sealer == nil) {
			t.Errorf("%s: stored as %q", name, stored)
		}
		if got, err := s.Open(ctx, tenant, stored); err != nil || !bytes.Equal(got, plain) {
			t.Errorf("%s: %q %v", name, got, err)
		}
		if _, err := s.Open(ctx, uuid.New(), stored); (err == nil) != (s.Sealer == nil) {
			t.Errorf("%s: opened for another tenant: %v", name, err)
		}
	}
}
