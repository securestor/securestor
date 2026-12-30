package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"mime/multipart"
	"net/http"

	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/rpm/rpmtest"
)

// request is one HTTP request of an upload.
type request struct {
	method, path string
	body         []byte
	headers      map[string]string
}

// upload is one artifact as its package manager would publish it: usually one
// request, several for formats made of parts.
type upload struct {
	requests []request
	// download is where the file can be read back. content is what must come
	// back, or nil if the server may write the file anew (Go modules).
	download string
	content  []byte
}

// file is one entry of an archive; the order is kept.
type file struct{ name, content string }

// packageType knows how to publish one repository type.
type packageType struct {
	name  string
	build func(repo repository, n int, payload string) upload
}

// packageTypes are the repository types the test can fill.
var packageTypes = []packageType{
	{"generic", viaAPI("bin")},
	{"firmware", viaAPI("bin")},
	{"model", viaAPI("bin")},
	{"dataset", viaAPI("bin")},
	{"helm", helmChart},
	{"npm", npmPackage},
	{"pypi", pypiWheel},
	{"maven", mavenJar},
	{"nuget", nugetPackage},
	{"go", goModule},
	{"cargo", cargoCrate},
	{"docker", dockerImage},
	{"apt", debPackage},
	{"rpm", rpmPackage},
	{"conan", conanRecipe},
	{"terraform", terraformModule},
}

func findType(name string) (packageType, bool) {
	for _, t := range packageTypes {
		if t.name == name {
			return t, true
		}
	}
	return packageType{}, false
}

// names spread the uploads over packages of ten versions each.
func names(n int) (name, version string) {
	return fmt.Sprintf("stress%d", n/10), fmt.Sprintf("1.%d.0", n%10)
}

// randomPayload does not compress, so sizes stay as asked and no archive
// looks like a zip bomb.
func randomPayload(rng *rand.Rand, size int) string {
	b := make([]byte, size)
	_, _ = rng.Read(b)
	return string(b)
}

func viaAPI(ext string) func(repository, int, string) upload {
	return func(repo repository, n int, payload string) upload {
		name, version := names(n)
		return apiUpload(repo, name, version, name+"-"+version+"."+ext, []byte(payload))
	}
}

// apiUpload uses the upload form of the web interface. The answer names the
// artifact, so the path to read it back is filled in from there.
func apiUpload(repo repository, name, version, filename string, data []byte) upload {
	body, contentType := form(map[string]string{"name": name, "version": version, "repository_id": repo.ID}, "file", filename, data)
	return upload{
		requests: []request{{http.MethodPost, "/api/v1/artifacts/upload", body, map[string]string{"Content-Type": contentType}}},
		content:  data,
	}
}

func helmChart(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := tgz(
		file{name + "/Chart.yaml", "apiVersion: v2\nname: " + name + "\nversion: " + version + "\ndescription: stress test\n"},
		file{name + "/values.yaml", "replicas: 1\n"},
		file{name + "/files/payload.bin", payload},
	)
	return apiUpload(repo, name, version, name+"-"+version+".tgz", data)
}

func npmPackage(repo repository, n int, payload string) upload {
	name, version := names(n)
	manifest := fmt.Sprintf(`{"name":%q,"version":%q,"license":"MIT"}`, name, version)
	data := tgz(file{"package/package.json", manifest}, file{"package/payload.bin", payload})
	s1, s512 := sha1.Sum(data), sha512.Sum512(data)
	body, _ := json.Marshal(map[string]any{
		"_id": name, "name": name, "dist-tags": map[string]string{"latest": version},
		"versions": map[string]any{version: map[string]any{
			"name": name, "version": version, "license": "MIT",
			"dist": map[string]string{
				"shasum":    hex.EncodeToString(s1[:]),
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:]),
			},
		}},
		"_attachments": map[string]any{name + "-" + version + ".tgz": map[string]any{
			"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(data), "length": len(data),
		}},
	})
	base := "/npm/" + repo.Name + "/" + name
	return upload{
		requests: []request{{http.MethodPut, base, body, map[string]string{"Content-Type": "application/json"}}},
		download: base + "/-/" + name + "-" + version + ".tgz", content: data,
	}
}

func pypiWheel(repo repository, n int, payload string) upload {
	name, version := names(n)
	info := name + "-" + version + ".dist-info/"
	data := zipOf(
		file{name + "/__init__.py", ""},
		file{name + "/payload.bin", payload},
		file{info + "METADATA", "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"},
		file{info + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"},
	)
	filename := name + "-" + version + "-py3-none-any.whl"
	sum := sha256.Sum256(data)
	body, contentType := form(map[string]string{
		":action": "file_upload", "name": name, "version": version, "filetype": "bdist_wheel",
		"sha256_digest": hex.EncodeToString(sum[:]),
	}, "content", filename, data)
	return upload{
		requests: []request{{http.MethodPost, "/pypi/" + repo.Name + "/", body, map[string]string{"Content-Type": contentType}}},
		download: "/pypi/" + repo.Name + "/files/" + name + "/" + filename, content: data,
	}
}

func mavenJar(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := zipOf(file{"META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n"}, file{"payload.bin", payload})
	base := "/maven/" + repo.Name + "/com/example/" + name + "/" + version + "/" + name + "-" + version
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>` +
		`<groupId>com.example</groupId><artifactId>` + name + `</artifactId><version>` + version + `</version></project>`
	return upload{
		requests: []request{
			{http.MethodPut, base + ".jar", data, nil},
			{http.MethodPut, base + ".pom", []byte(pom), nil},
		},
		download: base + ".jar", content: data,
	}
}

func nugetPackage(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := zipOf(
		file{name + ".nuspec", `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>
<id>` + name + `</id><version>` + version + `</version><authors>stress</authors><description>stress test</description>
</metadata></package>`},
		file{"content/payload.bin", payload},
	)
	body, contentType := form(nil, "package", "package.nupkg", data)
	return upload{
		requests: []request{{http.MethodPut, "/nuget/" + repo.Name + "/api/v2/package", body, map[string]string{"Content-Type": contentType}}},
		download: "/nuget/" + repo.Name + "/v3/flatcontainer/" + name + "/" + version + "/" + name + "." + version + ".nupkg", content: data,
	}
}

func goModule(repo repository, n int, payload string) upload {
	name, version := names(n)
	module, version := "example.com/stress/"+name, "v"+version
	prefix := module + "@" + version + "/"
	data := zipOf(
		file{prefix + "go.mod", "module " + module + "\n\ngo 1.22\n"},
		file{prefix + "m.go", "package " + name + "\n"},
		file{prefix + "payload.bin", payload},
	)
	path := "/go/" + repo.Name + "/" + module + "/@v/" + version + ".zip"
	return upload{requests: []request{{http.MethodPut, path, data, nil}}, download: path}
}

func cargoCrate(repo repository, n int, payload string) upload {
	name, version := names(n)
	prefix := name + "-" + version + "/"
	data := tgz(
		file{prefix + "Cargo.toml", fmt.Sprintf("[package]\nname = %q\nversion = %q\n", name, version)},
		file{prefix + "payload.bin", payload},
	)
	meta := fmt.Sprintf(`{"name":%q,"vers":%q,"deps":[],"features":{},"description":"stress test","license":"MIT"}`, name, version)
	body := binary.LittleEndian.AppendUint32(nil, uint32(len(meta)))
	body = append(body, meta...)
	body = binary.LittleEndian.AppendUint32(body, uint32(len(data)))
	body = append(body, data...)
	base := "/cargo/" + repo.Name + "/api/v1/crates/"
	return upload{
		requests: []request{{http.MethodPut, base + "new", body, nil}},
		download: base + name + "/" + version + "/download", content: data,
	}
}

func terraformModule(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := tgz(file{"main.tf", "variable \"name\" {}\n"}, file{"payload.bin", payload})
	base := "/terraform/" + repo.Name + "/" + name + "/aws/" + version
	return upload{
		requests: []request{{http.MethodPut, base + ".tar.gz", data, nil}},
		// Clients get the address of the file from here
		download: base + "/download",
	}
}

func dockerImage(repo repository, n int, payload string) upload {
	name, version := names(n)
	layerTar := debtest.Tar(map[string]string{"payload.bin": payload}, "")
	layer := gzipOf(layerTar)
	config, _ := json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux", "config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": []string{digest(layerTar)}},
	})
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	manifest, _ := json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": manifestType,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(config), "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": digest(layer), "size": len(layer)}},
	})
	base := "/v2/" + repo.Name + "/" + name
	octets := map[string]string{"Content-Type": "application/octet-stream"}
	return upload{
		requests: []request{
			{http.MethodPost, base + "/blobs/uploads/?digest=" + digest(config), config, octets},
			{http.MethodPost, base + "/blobs/uploads/?digest=" + digest(layer), layer, octets},
			{http.MethodPut, base + "/manifests/" + version, manifest, map[string]string{"Content-Type": manifestType}},
		},
		// By manifest: that is what the download policy decides about
		download: base + "/manifests/" + version, content: manifest,
	}
}

func debPackage(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := debtest.Build(debtest.Control(name, version, "amd64"), map[string]string{"./usr/share/" + name + "/payload.bin": payload}, "gz")
	base, filename := "/apt/"+repo.Name+"/pool/", name+"_"+version+"_amd64.deb"
	return upload{
		requests: []request{{http.MethodPut, base + "stable/main/" + filename, data, nil}},
		download: base + name + "/0/" + filename, content: data,
	}
}

func rpmPackage(repo repository, n int, payload string) upload {
	name, version := names(n)
	data := rpmtest.Build(name, version, "1", "x86_64", map[string]string{"/usr/share/" + name + "/payload.bin": payload}, "gzip", nil)
	channel, filename := "/rpm/"+repo.Name+"/stable/", name+"-"+version+"-1.x86_64.rpm"
	return upload{
		requests: []request{{http.MethodPut, channel + filename, data, nil}},
		download: channel + "Packages/0/" + filename, content: data,
	}
}

// conanRecipe publishes a recipe revision without binaries.
func conanRecipe(repo repository, n int, payload string) upload {
	name, version := names(n)
	export := tgz(file{"payload.bin", payload})
	recipe := "from conan import ConanFile\n\nclass Stress(ConanFile):\n    name = \"" + name + "\"\n    version = \"" + version + "\"\n    license = \"MIT\"\n"
	revision := sha1.Sum([]byte(recipe))
	base := "/conan/" + repo.Name + "/v2/conans/" + name + "/" + version + "/_/_/revisions/" + hex.EncodeToString(revision[:]) + "/files/"
	u := upload{download: base + "conan_export.tgz", content: export}
	// The manifest comes last: it completes the revision
	for _, f := range []file{{"conan_export.tgz", string(export)}, {"conanfile.py", recipe}, {"conanmanifest.txt", "1700000000\nconanfile.py: aa\n"}} {
		sum := sha1.Sum([]byte(f.content))
		u.requests = append(u.requests, request{http.MethodPut, base + f.name, []byte(f.content), map[string]string{"X-Checksum-Sha1": hex.EncodeToString(sum[:])}})
	}
	return u
}

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func gzipOf(data []byte) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write(data) // a bytes.Buffer does not fail
	_ = w.Close()
	return b.Bytes()
}

func tgz(files ...file) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range files {
		_ = w.WriteHeader(&tar.Header{Name: f.name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f.content))})
		_, _ = w.Write([]byte(f.content))
	}
	_ = w.Close()
	return gzipOf(b.Bytes())
}

func zipOf(files ...file) []byte {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, f := range files {
		e, _ := w.Create(f.name)
		_, _ = e.Write([]byte(f.content))
	}
	_ = w.Close()
	return b.Bytes()
}

func form(fields map[string]string, fileField, filename string, data []byte) (body []byte, contentType string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for k, v := range fields {
		_ = w.WriteField(k, v)
	}
	part, _ := w.CreateFormFile(fileField, filename)
	_, _ = part.Write(data)
	_ = w.Close()
	return b.Bytes(), w.FormDataContentType()
}
