package registry

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

type sameFileBackend struct{ *memBackend }

func (sameFileBackend) SaveArtifact(context.Context, *models.Artifact) error {
	return repository.ErrSameFile
}
func (sameFileBackend) CreateArtifact(context.Context, *models.Artifact) error {
	return repository.ErrSameFile
}

// A file that is also in a confined storage zone is refused in every format,
// with the reason, and its content does not stay.
func TestSameFileIsRefusedInEveryFormat(t *testing.T) {
	for name, try := range map[string]func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder){
		"maven": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f, _, _ := mavenFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.do("PUT", "/maven/libs/com/acme/core/1.0/core-1.0.jar", "key-a:rw", bytes.NewReader(testWheel("x")))
			}
		},
		"npm": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := newFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.do("PUT", "/npm/js/util", "key-a:rw", bytes.NewReader(npmPublishBody("util", "1.0.0", testTGZ("tarball"), map[string]string{"latest": "1.0.0"})))
			}
		},
		"pypi": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := newFixture(t)
			return f, func() *httptest.ResponseRecorder {
				body, ct := twineUpload("demo", "1.0", "demo-1.0-py3-none-any.whl", testWheel("x"), "")
				return f.do("POST", "/pypi/py/legacy/", "key-a:rw", body, "Content-Type", ct)
			}
		},
		"cargo": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := cargoFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.cargoDo("PUT", "crates/api/v1/crates/new", "key-a:rw", cargoBody("lib", "1.0.0"))
			}
		},
		"go": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := goFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.goPut("key-a:rw", "example.com/m", "v1.0.0", "module example.com/m\n")
			}
		},
		"nuget": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := nugetFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.nugetPush("dotnet", "key-a:rw", nupkg(t, "X", "1.0.0", nil))
			}
		},
		"apt": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f, _ := aptFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.do("PUT", "/apt/debs/pool/stable/main/x.deb", "key-a:rw", bytes.NewReader(debtest.Build(debtest.Control("demo", "1.0", "amd64"), nil, "gz")))
			}
		},
		"docker": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := newFixture(t)
			config, layer := f.pushBlob("app", []byte("{}")), f.pushBlob("app", []byte("layer"))
			return f, func() *httptest.ResponseRecorder {
				return f.do("PUT", "/v2/containers/app/manifests/v1", "key-a:rw", bytes.NewReader(imageManifest(config, layer, 2, 5)))
			}
		},
		"conan": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := conanFixture(t)
			f.conanPut(zlibRev+"/files/conanfile.py", conanRecipe, 201)
			return f, func() *httptest.ResponseRecorder {
				return f.conanDo("PUT", zlibRev+"/files/conanmanifest.txt", "key-a:rw", "1700000000\nconanfile.py: aa\n")
			}
		},
		"huggingface": func(t *testing.T) (*fixture, func() *httptest.ResponseRecorder) {
			f := hfFixture(t)
			return f, func() *httptest.ResponseRecorder {
				return f.hf("POST", "ml/api/models/acme/m/commit/main", "key-a:rw", hfLine("header", map[string]any{"summary": "change"})+hfText64("README.md", hfReadme))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, upload := try(t)
			f.svc.Backend = sameFileBackend{f.mem}
			before := len(f.mem.blobs)
			w := upload()
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "storage zone") {
				t.Errorf("%d %s", w.Code, w.Body)
			}
			if len(f.mem.artifacts) != 0 || len(f.scanned) != 0 {
				t.Error("something was recorded")
			}
			if name != "docker" && name != "huggingface" && name != "conan" && len(f.mem.blobs) != before {
				t.Errorf("%d blobs are left", len(f.mem.blobs)-before)
			}
		})
	}
}
