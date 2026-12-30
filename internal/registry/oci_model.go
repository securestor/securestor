package registry

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/models"
)

// AI models in Docker repositories. Docker Model Runner, KitOps, ModelPack tools, Ollama and ORAS
// push models as OCI artifacts: a manifest whose layers are the files of the model. They are
// scanned as models, not as container images.

// Media types that only models have, and the format they belong to.
var ociModelTypes = []struct{ prefix, format string }{
	{"application/vnd.cncf.model.", "modelpack"},
	{"application/vnd.cnai.model.", "modelpack"}, // its name before it joined the CNCF
	{"application/vnd.docker.ai.", "docker"},
	{"application/vnd.kitops.modelkit.", "kitops"},
	{"application/vnd.ollama.image.", "ollama"},
}

const (
	annotationModelPath = "org.cncf.model.filepath"
	annotationTitle     = "org.opencontainers.image.title"
)

var modelFileExts = []string{".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".keras", ".h5", ".tflite"}

var errMixedModel = errors.New("the manifest is a container image that also has layers of an AI model, so neither scan would cover it; push them separately")

func ociModelType(mediaType string) string {
	for _, t := range ociModelTypes {
		if strings.HasPrefix(mediaType, t.prefix) {
			return t.format
		}
	}
	return ""
}

// ociModelFormat returns the format of the model a manifest describes, or "" for anything else.
//
// What a container runtime can start must never count as a model, or it would escape the scans for
// images. Runtimes only start manifests with the config of an image. Ollama uses that config too,
// so then every layer has to be one of a model.
func ociModelFormat(m manifestDoc) (string, error) {
	if m.Config == nil {
		return "", nil
	}
	format, others := "", 0
	for _, l := range m.Layers {
		if f := ociModelType(l.MediaType); f == "" {
			others++
		} else if format == "" {
			format = f
		}
	}
	switch m.Config.MediaType {
	case "", "application/vnd.docker.container.image.v1+json", "application/vnd.oci.image.config.v1+json":
		if format != "" && others > 0 {
			return "", errMixedModel
		}
		return format, nil
	}
	for _, mediaType := range []string{m.ArtifactType, m.Config.MediaType} {
		if f := ociModelType(mediaType); f != "" {
			return f, nil
		}
	}
	if format != "" {
		return format, nil
	}
	for _, l := range m.Layers {
		name := strings.ToLower(l.Annotations[annotationTitle])
		for _, ext := range modelFileExts {
			if strings.HasSuffix(name, ext) {
				return "oras", nil
			}
		}
	}
	return "", nil
}

// ociModelFile names a layer's file for the scanners, which go by the name where the content does
// not tell. No name leads out of the archive.
func ociModelFile(l descriptor, i int) string {
	for _, key := range []string{annotationModelPath, annotationTitle} {
		if name := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(l.Annotations[key], "\\", "/")), "/"); name != "" {
			return name
		}
	}
	kind := l.MediaType[strings.LastIndexByte(l.MediaType, '/')+1:]
	switch {
	case strings.HasSuffix(kind, ".license"):
		return fmt.Sprintf("LICENSE-%d", i)
	case strings.Contains(kind, "gguf"), strings.HasSuffix(kind, ".mmproj"), kind == "vnd.ollama.image.model", kind == "vnd.ollama.image.projector":
		return fmt.Sprintf("layer-%d.gguf", i)
	case strings.Contains(kind, "safetensors"), kind == "vnd.ollama.image.tensor":
		return fmt.Sprintf("layer-%d.safetensors", i)
	}
	return fmt.Sprintf("layer-%d", i)
}

// writeModelTar writes the files of a model to w as one tar.
func (s *Service) writeModelTar(ctx context.Context, repo *models.Repository, m manifestDoc, w io.Writer) error {
	tw := tar.NewWriter(w)
	var total int64
	seen := map[string]bool{}
	add := func(name string, d descriptor) error {
		blob, err := s.openBlob(ctx, repo, blobID(d.Digest))
		if foreignLayer(d) && errors.Is(err, ErrNotFound) {
			return nil // not stored here
		}
		if err != nil {
			return fmt.Errorf("blob %s: %w", d.Digest, err)
		}
		defer blob.Close()
		if total += blob.Size(); total > maxScanImageBlobs*s.maxBlob() {
			return errTooLarge
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: blob.Size(), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err = io.Copy(tw, blob.Reader())
		return err
	}
	if err := add("oci-config.json", *m.Config); err != nil {
		return err
	}
	seen["oci-config.json"] = true
	for i, l := range m.Layers {
		name := ociModelFile(l, i+1)
		if seen[name] {
			name = fmt.Sprintf("layer-%d/%s", i+1, name)
		}
		seen[name] = true
		if err := add(name, l); err != nil {
			return err
		}
	}
	return tw.Close()
}

// ScanType is the type whose scan workflow applies to an artifact. It is read from the content, so
// that it holds for what was pushed before the server knew models, and then recorded: the rules of
// scan workflows and the UI go by the record.
func (s *Service) ScanType(ctx context.Context, a *models.Artifact) string {
	if a.Type != "docker" || !pushedImage(a) {
		return a.Type
	}
	m, err := s.manifestToScan(ctx, &models.Repository{ID: a.RepositoryID, TenantID: a.TenantID, Type: a.Type}, a)
	if err != nil {
		return a.Type // the scan reports the error
	}
	format, err := ociModelFormat(m.doc)
	if err != nil || format == "" {
		return a.Type
	}
	if a.ScanType() != models.ScanTypeModel {
		if err := s.Backend.SetModelFormat(ctx, a, format); err != nil {
			slog.WarnContext(ctx, "the format of a model could not be recorded", "component", "registry", "artifact_id", a.ID, "error", err)
		}
	}
	return models.ScanTypeModel
}

type scanManifest struct {
	doc               manifestDoc
	digest, mediaType string
	body              []byte
}

// manifestToScan reads the manifest of an image; for a multi-platform index, that of the
// linux/amd64 image or the first one.
func (s *Service) manifestToScan(ctx context.Context, repo *models.Repository, a *models.Artifact) (*scanManifest, error) {
	digest := a.Checksum
	body, err := s.getBlob(ctx, repo, manifestID(digest))
	if err != nil {
		return nil, fmt.Errorf("manifest %s: %w", digest, err)
	}
	var m manifestDoc
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	mediaType, _ := a.Metadata["media_type"].(string)
	if isIndex(mediaType) || (m.Config == nil && len(m.Manifests) > 0) {
		if len(m.Manifests) == 0 {
			return nil, errors.New("empty image index")
		}
		pick := m.Manifests[0]
		for _, child := range m.Manifests {
			if child.Platform["os"] == "linux" && child.Platform["architecture"] == "amd64" {
				pick = child
				break
			}
		}
		digest, mediaType = pick.Digest, pick.MediaType
		if body, err = s.getBlob(ctx, repo, manifestID(digest)); err != nil {
			return nil, fmt.Errorf("manifest %s: %w", digest, err)
		}
		m = manifestDoc{}
		if err := json.Unmarshal(body, &m); err != nil || m.Config == nil {
			return nil, errors.New("index does not reference an image manifest")
		}
		if m.MediaType != "" {
			mediaType = m.MediaType
		}
	}
	if m.Config == nil {
		return nil, errors.New("not an image manifest")
	}
	if mediaType == "" {
		mediaType = mtOCIManifest
	}
	return &scanManifest{doc: m, digest: digest, mediaType: mediaType, body: body}, nil
}
