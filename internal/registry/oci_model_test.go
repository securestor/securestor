package registry

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/models"
)

const (
	mtImageConfig = "application/vnd.docker.container.image.v1+json"
	mtImageLayer  = "application/vnd.docker.image.rootfs.diff.tar.gzip"
)

func TestOCIModelFormat(t *testing.T) {
	layer := func(mediaType, title string) descriptor {
		return descriptor{MediaType: mediaType, Annotations: map[string]string{annotationTitle: title}}
	}
	cases := map[string]struct {
		artifactType, config string
		layers               []descriptor
		want                 string
		refused              bool
	}{
		"Docker Model Runner":  {"", "application/vnd.docker.ai.model.config.v0.1+json", []descriptor{layer("application/vnd.docker.ai.gguf.v3", "")}, "docker", false},
		"KitOps":               {"application/vnd.kitops.modelkit.manifest.v1+json", "application/vnd.kitops.modelkit.config.v1+json", nil, "kitops", false},
		"ModelPack":            {"application/vnd.cncf.model.manifest.v1+json", "application/vnd.cncf.model.config.v1+json", nil, "modelpack", false},
		"ModelPack, old name":  {"", "application/vnd.cnai.model.config.v1+json", nil, "modelpack", false},
		"Ollama":               {"", mtImageConfig, []descriptor{layer("application/vnd.ollama.image.model", ""), layer("application/vnd.ollama.image.license", "")}, "ollama", false},
		"ORAS model":           {"application/vnd.unknown.artifact.v1", "application/vnd.oci.empty.v1+json", []descriptor{layer("application/vnd.oci.image.layer.v1.tar", "m/Model.PKL")}, "oras", false},
		"ORAS text":            {"", "application/vnd.oci.empty.v1+json", []descriptor{layer("text/plain", "notes.txt")}, "", false},
		"Helm chart":           {"", "application/vnd.cncf.helm.config.v1+json", []descriptor{layer("application/vnd.cncf.helm.chart.content.v1.tar+gzip", "")}, "", false},
		"image":                {"", mtImageConfig, []descriptor{layer(mtImageLayer, "")}, "", false},
		"image called a model": {"application/vnd.cncf.model.manifest.v1+json", mtImageConfig, []descriptor{layer(mtImageLayer, "model.gguf")}, "", false},
		"image with a model":   {"", mtImageConfig, []descriptor{layer(mtImageLayer, ""), layer("application/vnd.ollama.image.model", "")}, "", true},
	}
	for name, c := range cases {
		got, err := ociModelFormat(manifestDoc{ArtifactType: c.artifactType, Config: &descriptor{MediaType: c.config}, Layers: c.layers})
		if got != c.want || (err != nil) != c.refused {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	if got, err := ociModelFormat(manifestDoc{}); got != "" || err != nil {
		t.Errorf("no config: %q, %v", got, err)
	}
}

func TestOCIModelFileNames(t *testing.T) {
	for _, c := range []struct{ mediaType, key, value, want string }{
		{"application/vnd.cncf.model.weight.v1.raw", annotationModelPath, "text/model.safetensors", "text/model.safetensors"},
		{"application/vnd.oci.image.layer.v1.tar", annotationTitle, "evil.pkl", "evil.pkl"},
		{"application/vnd.cncf.model.weight.v1.raw", annotationModelPath, "../../../etc/cron.d/x", "etc/cron.d/x"},
		{"application/vnd.cncf.model.weight.v1.raw", annotationModelPath, `..\..\x.pt`, "x.pt"},
		{"application/vnd.docker.ai.gguf.v3", annotationModelPath, "/..", "layer-3.gguf"},
		{"application/vnd.docker.ai.mmproj", "", "", "layer-3.gguf"},
		{"application/vnd.docker.ai.safetensors", "", "", "layer-3.safetensors"},
		{"application/vnd.ollama.image.model", "", "", "layer-3.gguf"},
		{"application/vnd.ollama.image.license", "", "", "LICENSE-3"},
		{"application/vnd.kitops.modelkit.model.v1.tar+gzip", "", "", "layer-3"},
	} {
		if got := ociModelFile(descriptor{MediaType: c.mediaType, Annotations: map[string]string{c.key: c.value}}, 3); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.mediaType, c.value, got, c.want)
		}
	}
}

func (f *fixture) modelManifest(config string, layers ...descriptor) []byte {
	cfg := []byte(`{"descriptor":{}}`)
	m, _ := json.Marshal(map[string]interface{}{
		"schemaVersion": 2, "mediaType": mtOCIManifest,
		"config": descriptor{MediaType: config, Digest: f.pushBlob("llm", cfg), Size: int64(len(cfg))}, "layers": layers,
	})
	return m
}

func TestDockerModelIsScannedAsModel(t *testing.T) {
	f := newFixture(t)
	weights, license := []byte("GGUF weights"), []byte("MIT License")
	named := func(mediaType, name string, data []byte) descriptor {
		return descriptor{MediaType: mediaType, Digest: f.pushBlob("llm", data), Size: int64(len(data)), Annotations: map[string]string{annotationModelPath: name}}
	}
	model := f.modelManifest("application/vnd.docker.ai.model.config.v0.2+json",
		named("application/vnd.docker.ai.gguf.v3", "a/m.gguf", weights),
		named("application/vnd.docker.ai.license", "a/m.gguf", license)) // the same name twice
	put := func(tag string, body []byte, want int) string {
		return f.expect(f.do("PUT", "/v2/containers/llm/manifests/"+tag, "key-a:rw", bytes.NewReader(body)), want).Body.String()
	}
	put("1", model, http.StatusCreated)
	ctx := context.Background()
	a, err := f.mem.FindArtifact(ctx, f.mem.repos[0], "llm", "1")
	if err != nil || a.Type != "docker" || a.Metadata[models.MetaOCIModel] != "docker" {
		t.Fatalf("artifact %+v, %v", a, err)
	}
	delete(a.Metadata, models.MetaOCIModel) // as pushed before models were recognised
	if got := f.svc.ScanType(ctx, a); got != "model" {
		t.Errorf("scan type %q", got)
	}
	if a.Metadata[models.MetaOCIModel] != "docker" || a.ScanType() != "model" {
		t.Errorf("not recorded: %v", a.Metadata)
	}
	archive, ok, err := scanSource(f.svc, a)
	if err != nil || !ok {
		t.Fatalf("scan source: %v, %v", ok, err)
	}
	files := map[string]string{}
	for tr := tar.NewReader(bytes.NewReader(archive)); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		files[h.Name] = string(b)
	}
	if len(files) != 3 || files["a/m.gguf"] != string(weights) || files["layer-2/a/m.gguf"] != string(license) || files["oci-config.json"] == "" {
		t.Errorf("files %v", files)
	}

	// An image stays an image, whatever else it claims to be
	image := f.modelManifest(mtImageConfig, named(mtImageLayer, "m.gguf", weights))
	put("2", image, http.StatusCreated)
	if a, _ = f.mem.FindArtifact(ctx, f.mem.repos[0], "llm", "2"); f.svc.ScanType(ctx, a) != "docker" || a.Metadata[models.MetaOCIModel] != nil {
		t.Errorf("image: %q, %v", f.svc.ScanType(ctx, a), a.Metadata)
	}
	mixed := f.modelManifest(mtImageConfig, named(mtImageLayer, "", weights), named("application/vnd.ollama.image.model", "", weights))
	if msg := put("3", mixed, http.StatusBadRequest); !strings.Contains(msg, "push them separately") {
		t.Errorf("mixed: %s", msg)
	}
}
