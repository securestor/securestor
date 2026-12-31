package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/models"
)

// What the scanners get to see of an image, a model or another OCI artifact, whether it was pushed
// here or comes from a remote registry.

// maxScanImageBlobs bounds the archive built for scanning, in units of
// the per-blob limit (it is written to disk, not memory).
const maxScanImageBlobs = 8

// OpenBlobFunc opens the blob with a digest and returns its size (ErrNotFound if there is none).
type OpenBlobFunc func(digest string) (io.ReadCloser, int64, error)

type blobReadCloser struct {
	io.Reader
	io.Closer
}

func (s *Service) blobOpener(ctx context.Context, repo *models.Repository) OpenBlobFunc {
	return func(digest string) (io.ReadCloser, int64, error) {
		blob, err := s.openBlob(ctx, repo, blobID(digest))
		if err != nil {
			return nil, 0, err
		}
		return blobReadCloser{blob.Reader(), blob}, blob.Size(), nil
	}
}

// scanTar is a tar of an image's parts that stops at a total size.
type scanTar struct {
	*tar.Writer
	left int64
	open OpenBlobFunc
}

func newScanTar(w io.Writer, maxBlob int64, open OpenBlobFunc) *scanTar {
	return &scanTar{Writer: tar.NewWriter(w), left: maxScanImageBlobs * maxBlob, open: open}
}

func (t *scanTar) entry(name string, size int64, src io.Reader) error {
	if t.left -= size; t.left < 0 {
		return errTooLarge
	}
	if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
		return err
	}
	_, err := io.Copy(t, src)
	return err
}

func (t *scanTar) data(name string, b []byte) error {
	return t.entry(name, int64(len(b)), bytes.NewReader(b))
}

func (t *scanTar) blob(name string, d descriptor) error {
	r, size, err := t.open(d.Digest)
	if foreignLayer(d) && errors.Is(err, ErrNotFound) {
		return nil // not stored here
	}
	if err != nil {
		return fmt.Errorf("blob %s: %w", d.Digest, err)
	}
	defer r.Close()
	return t.entry(name, size, r)
}

// writeImageTar writes an OCI image layout, with the `docker save` manifest too, as Docker 25+
// writes it: Trivy reads an image tar only in that form (an OCI layout it reads only as a
// directory). Layers are copied one at a time.
func writeImageTar(m *scanManifest, t *scanTar) error {
	blobPath := func(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }
	index, _ := json.Marshal(map[string]interface{}{
		"schemaVersion": 2,
		"mediaType":     mtOCIIndex,
		"manifests":     []descriptor{{MediaType: m.mediaType, Digest: m.digest, Size: int64(len(m.body))}},
	})
	saved := struct {
		Config   string
		RepoTags []string
		Layers   []string
	}{Config: blobPath(m.doc.Config.Digest), RepoTags: []string{}}
	for _, l := range m.doc.Layers {
		saved.Layers = append(saved.Layers, blobPath(l.Digest))
	}
	dockerManifest, _ := json.Marshal([]interface{}{saved})
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)}, {"index.json", index},
		{blobPath(m.digest), m.body}, {"manifest.json", dockerManifest},
	} {
		if err := t.data(f.name, f.data); err != nil {
			return err
		}
	}
	for _, ref := range append([]descriptor{*m.doc.Config}, m.doc.Layers...) {
		if err := t.blob(blobPath(ref.Digest), ref); err != nil {
			return err
		}
	}
	return t.Close()
}

// writeFilesTar writes the config and the files of a model or another artifact that is no
// container image.
func writeFilesTar(m manifestDoc, t *scanTar) error {
	const config = "oci-config.json"
	if err := t.blob(config, *m.Config); err != nil {
		return err
	}
	seen := map[string]bool{config: true}
	for i, l := range m.Layers {
		name := ociModelFile(l, i+1)
		if seen[name] {
			name = fmt.Sprintf("layer-%d/%s", i+1, name)
		}
		seen[name] = true
		if err := t.blob(name, l); err != nil {
			return err
		}
	}
	return t.Close()
}

// RemoteImage is the manifest of one image, model or other artifact in a remote registry.
type RemoteImage struct{ m scanManifest }

// ParseRemoteImage reads a manifest. It returns nil for an index, which only lists other
// manifests. mediaType is what the registry says it is.
func ParseRemoteImage(body []byte, digest, mediaType string) (*RemoteImage, error) {
	var doc manifestDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", digest, err)
	}
	single := doc.Config != nil || len(doc.Layers) > 0
	switch {
	case single && len(doc.Manifests) > 0:
		// One client would read an index and another an image
		return nil, fmt.Errorf("manifest %s is an image and an index at once", digest)
	case !single && doc.Manifests != nil:
		return nil, nil
	case doc.Config == nil:
		return nil, fmt.Errorf("manifest %s has no config", digest)
	}
	for _, d := range append([]descriptor{*doc.Config}, doc.Layers...) {
		if !digestRe.MatchString(d.Digest) {
			return nil, fmt.Errorf("manifest %s: %q is not a sha256 digest", digest, d.Digest)
		}
	}
	if doc.MediaType != "" {
		mediaType = doc.MediaType
	}
	return &RemoteImage{scanManifest{doc: doc, digest: digest, mediaType: mediaType, body: body}}, nil
}

// Blobs are the digests of the config and the layers, each once. The registry may not have those in
// foreign; if it has one, it belongs to the scan, because clients may use it.
func (i *RemoteImage) Blobs() (digests []string, foreign map[string]bool) {
	foreign = map[string]bool{}
	for _, d := range append([]descriptor{*i.m.doc.Config}, i.m.doc.Layers...) {
		if !slices.Contains(digests, d.Digest) {
			digests = append(digests, d.Digest)
			foreign[d.Digest] = foreignLayer(d)
		}
	}
	return digests, foreign
}

const mtHelmChart = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"

// WriteScanFile writes what the scanners should read to w, and returns the type to scan it as and
// a file name for it.
func (i *RemoteImage) WriteScanFile(w io.Writer, maxBlob int64, open OpenBlobFunc) (scanType, name string, err error) {
	doc, t := i.m.doc, newScanTar(w, maxBlob, open)
	format, err := ociModelFormat(doc)
	if err != nil {
		return "", "", err
	}
	if format != "" {
		return models.ScanTypeModel, "model.tar", writeFilesTar(doc, t)
	}
	// Signatures and attestations have the config of an image, but only JSON in it
	image, err := isImageConfig(doc.Config.MediaType), nil
	if image {
		var documents bool
		if documents, err = onlyJSON(doc.Layers, open); err != nil {
			return "", "", err
		}
		image = !documents
	}
	if image {
		return "docker", "image.tar", writeImageTar(&i.m, t)
	}
	if len(doc.Layers) > 0 && doc.Layers[0].MediaType == mtHelmChart {
		r, _, err := open(doc.Layers[0].Digest)
		if err != nil {
			return "", "", err
		}
		defer r.Close()
		_, err = io.Copy(w, r)
		return "helm", "chart.tgz", err
	}
	return "generic", "artifact.tar", writeFilesTar(doc, t)
}

// onlyJSON reports whether every layer is a JSON document, whatever the manifest calls it: Docker
// does not go by the media type of a layer.
func onlyJSON(layers []descriptor, open OpenBlobFunc) (bool, error) {
	const limit = 32 << 20
	for _, l := range layers {
		if foreignLayer(l) || l.Size > limit {
			return false, nil
		}
		r, size, err := open(l.Digest)
		if err != nil {
			return false, fmt.Errorf("blob %s: %w", l.Digest, err)
		}
		var data []byte
		if size <= limit {
			data, err = io.ReadAll(r)
		}
		r.Close()
		if err != nil {
			return false, err
		}
		if !json.Valid(data) {
			return false, nil
		}
	}
	return len(layers) > 0, nil
}
