package handlers

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/mod/sumdb/dirhash"

	"github.com/securestor/securestor/internal/downloadgate"
)

func goZip(t *testing.T, modPath, version string, files map[string]string) (data, sum string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, text := range files {
		w, _ := zw.Create(modPath + "@" + version + "/" + name)
		_, _ = io.WriteString(w, text)
	}
	_ = zw.Close()
	file := filepath.Join(t.TempDir(), "m.zip")
	if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := dirhash.HashZip(file, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	return buf.String(), sum
}

func crateFile(name, version string, files map[string]string) string {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for f, text := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name + "-" + version + "/" + f, Mode: 0o644, Size: int64(len(text)), Typeflag: tar.TypeReg})
		_, _ = io.WriteString(tw, text)
	}
	_, _ = tw.Close(), gz.Close()
	return buf.String()
}

func TestProxyGo(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	p.cfg.upstreams.goProxy, p.cfg.upstreams.goSum = u.url+"/go", u.url+"/sum"
	tenant := uuid.New()
	const mod = "github.com/!acme/lib/"
	data, sum := goZip(t, "github.com/Acme/lib", "v1.0.0", map[string]string{"go.mod": "module github.com/Acme/lib\nrequire old.example/x v0.1.0\n", "lib.go": "package lib"})
	u.set("/go/"+mod+"@v/list", "v1.0.0\n")
	u.set("/go/"+mod+"@v/v1.0.0.info", `{"Version":"v1.0.0"}`)
	u.set("/go/"+mod+"@v/v1.0.0.mod", "module github.com/Acme/lib\n")
	u.set("/go/"+mod+"@v/v1.0.0.zip", data)
	u.set("/go/"+mod+"@v/main.info", `{"Version":"v1.0.1-0.20260101000000-abcdefabcdef"}`)
	u.set("/go/"+mod+"@latest", `{"Version":"v1.0.0"}`)
	record := func(sum string) string {
		return "1\ngithub.com/Acme/lib v1.0.0 " + sum + "\ngithub.com/Acme/lib v1.0.0/go.mod h1:x\n\ngo.sum database tree\n"
	}
	u.set("/sum/lookup/github.com/!acme/lib@v1.0.0", record(sum))
	u.set("/sum/tile/8/0/x001/234", "tile")
	u.set("/sum/latest", "tree")

	for path, want := range map[string]string{
		mod + "@v/list": "v1.0.0\n", mod + "@v/v1.0.0.info": `{"Version":"v1.0.0"}`, mod + "@v/v1.0.0.mod": "module github.com/Acme/lib\n", mod + "@latest": `{"Version":"v1.0.0"}`,
		mod + "@v/main.info":                                      `{"Version":"v1.0.1-0.20260101000000-abcdefabcdef"}`,
		"sumdb/sum.golang.org/supported":                          "",
		"sumdb/sum.golang.org/latest":                             "tree",
		"sumdb/sum.golang.org/tile/8/0/x001/234":                  "tile",
		"sumdb/sum.golang.org/lookup/github.com/!acme/lib@v1.0.0": record(sum),
	} {
		if got := p.get(200, "go", path, tenant); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
	if n := p.scanCount(); n != 0 {
		t.Errorf("%d scans of lists", n)
	}
	if got := p.get(200, "go", mod+"@v/v1.0.0.zip", tenant); got != data {
		t.Error("the zip is not the public one")
	}
	if scan, _ := p.lastScan(); scan != "go "+mod+"@v/v1.0.0.zip" {
		t.Errorf("scanned %q", scan)
	}
	if name, version := p.parseArtifactInfo(mod+"@v/v1.0.0.zip", "go"); name != "github.com/Acme/lib" || version != "v1.0.0" {
		t.Errorf("recorded as %s %s", name, version)
	}

	// Not what the checksum database has, or not in there
	for what, answer := range map[string]string{"another": record("h1:AAAA"), "no": "1\nother v1.0.0 " + sum + "\n"} {
		u.set("/sum/lookup/github.com/!acme/lib@v1.0.0", answer)
		p.InvalidateCacheKey("go:sumdb/sum.golang.org/lookup/github.com/!acme/lib@v1.0.0")
		p.InvalidateCacheKey("go:" + mod + "@v/v1.0.0.zip")
		if got := p.get(502, "go", mod+"@v/v1.0.0.zip", tenant); !strings.Contains(got, "integrity") {
			t.Errorf("%s checksum: %s", what, got)
		}
	}
	u.set("/sum/lookup/github.com/!acme/lib@v1.0.0", record(sum))
	p.InvalidateCacheKey("go:sumdb/sum.golang.org/lookup/github.com/!acme/lib@v1.0.0")

	// The go command stops at a 403, and shows the text
	p.mu.Lock()
	p.found.Counts.Critical = 1
	p.mu.Unlock()
	if got := p.get(403, "go", mod+"@v/v1.0.0.zip", uuid.New()); !strings.HasPrefix(got, "download blocked by security policy: 1 critical") {
		t.Errorf("refusal: %s", got)
	}
	for _, path := range []string{"github.com/none/@v/list", mod + "@v/main.zip", mod + "@v/v1.0.0.exe", "github.com/Acme/lib/@v/list", mod + "@v/v1.zip",
		"sumdb/other.example/supported", "sumdb/sum.golang.org/tile/8/0/../x", "sumdb/sum.golang.org/other", "github.com/acme"} {
		if w := p.remote("GET", "go", path, tenant); w.Code != 404 && w.Code != 400 {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}

func TestProxyCargo(t *testing.T) {
	u := newUpstream(t)
	p := remoteProxy(t, u)
	p.cfg.upstreams.cratesIndex, p.cfg.upstreams.cratesFiles, p.cfg.upstreams.cratesAPI = u.url+"/index", u.url+"/static", u.url+"/api"
	tenant := uuid.New()
	data := crateFile("Inflector", "1.0.0+a", map[string]string{"Cargo.toml": "", "Cargo.lock": "old"})
	index := fmt.Sprintf(`{"name":"Inflector","vers":"0.9.0","cksum":"00"}`+"\n"+`{"name":"Inflector","vers":"1.0.0+a","cksum":%q}`+"\n", hexSHA256(data))
	u.set("/index/in/fl/inflector", index)
	u.set("/static/crates/Inflector/Inflector-1.0.0%2Ba.crate", data)
	u.set("/static/crates/Inflector/Inflector-0.9.0.crate", data)
	u.set("/api/api/v1/crates?per_page=5&q=infl", `{"crates":[{"name":"Inflector"}]}`)

	if got := p.get(200, "cargo", "index/in/fl/inflector", tenant); got != index {
		t.Errorf("index: %s", got)
	}
	if got := p.get(200, "cargo", "api/v1/crates?q=infl&per_page=5", tenant); !strings.Contains(got, "Inflector") {
		t.Errorf("search: %s", got)
	}
	if got := p.get(200, "cargo", "api/v1/crates/Inflector/1.0.0+a/download", tenant); got != data {
		t.Error("the crate is not the public one")
	}
	if scan, _ := p.lastScan(); scan != "cargo crates/Inflector/Inflector-1.0.0+a.crate" {
		t.Errorf("scanned %q", scan)
	}
	if name, version := p.parseArtifactInfo("crates/Inflector/Inflector-1.0.0+a.crate", "cargo"); name != "Inflector" || version != "1.0.0+a" {
		t.Errorf("recorded as %s %s", name, version)
	}
	if got := p.get(502, "cargo", "api/v1/crates/Inflector/0.9.0/download", tenant); !strings.Contains(got, `"detail":"upstream content failed integrity`) {
		t.Errorf("another checksum: %s", got)
	}
	p.mu.Lock()
	p.found.Counts.Critical = 2
	p.mu.Unlock()
	if got := p.get(403, "cargo", "api/v1/crates/Inflector/1.0.0+a/download", uuid.New()); !strings.HasPrefix(got, `{"errors":[{"detail":"download blocked by security policy: 2 critical`) {
		t.Errorf("refusal: %s", got)
	}
	for _, path := range []string{"index/no/ne/nonesuch", "index/in/xx/inflector", "index/In/fl/Inflector", "index/config.json", "api/v1/crates/Inflector/latest/download", "api/v1/crates/a.b/1.0.0/download", "api/v1/me"} {
		p.get(404, "cargo", path, tenant)
	}
	p.get(400, "cargo", "api/v1/crates?q=a%0Ab", tenant)
}

func TestNewGoVersionsWait(t *testing.T) {
	u, p, ago := ageProxy(t, nil)
	p.cfg.upstreams.goProxy, p.cfg.upstreams.goSum = u.url+"/go", u.url+"/sum"
	tenant := uuid.New()
	// The commit of v1.2.0 says that it is old; proxy.golang.org got it just now
	publish := func(mod, version string, days int) {
		u.set("/go/"+mod+"/@v/"+version+".mod", "module "+mod, "Last-Modified", ago(days, http.TimeFormat))
		u.set("/go/"+mod+"/@v/"+version+".info", fmt.Sprintf(`{"Version":%q,"Time":"2020-01-01T00:00:00Z"}`, version))
		data, sum := goZip(t, mod, version, map[string]string{"go.mod": "module " + mod})
		u.set("/go/"+mod+"/@v/"+version+".zip", data)
		u.set("/sum/lookup/"+mod+"@"+version, "1\n"+mod+" "+version+" "+sum+"\n")
	}
	const lib = "example.com/lib"
	publish(lib, "v1.1.0", 30)
	publish(lib, "v1.2.0", 0)
	u.set("/go/"+lib+"/@v/list", "v1.2.0\nv1.1.0\nv1.0.0\n") // v1.0.0 has no date
	u.set("/go/"+lib+"/@latest", `{"Version":"v1.2.0"}`)

	w := p.remote("GET", "go", lib+"/@v/list", tenant)
	if w.Body.String() != "v1.1.0\nv1.0.0\n" || w.Header().Get(headerWithheld) != "v1.2.0" {
		t.Errorf("list: %q %v", w.Body, w.Header())
	}
	if got := p.get(200, "go", lib+"/@latest", tenant); !strings.Contains(got, `"v1.1.0"`) {
		t.Errorf("latest: %s", got)
	}
	p.get(200, "go", lib+"/@v/v1.2.0.mod", tenant) // the go command reads it of versions that it does not use
	p.get(200, "go", lib+"/@v/v1.1.0.zip", tenant)
	if got := p.get(403, "go", lib+"/@v/v1.2.0.zip", tenant); !strings.Contains(got, "example.com/lib v1.2.0 is too new") {
		t.Errorf("refusal: %s", got)
	}
	if got := p.get(403, "go", lib+"/@v/v1.0.0.zip", tenant); !strings.Contains(got, "could not be read") {
		t.Errorf("no date: %s", got)
	}

	// A module with commits only
	const commit = "v0.0.0-20200101000000-abcdefabcdef"
	publish("example.com/new", commit, 1)
	u.set("/go/example.com/new/@v/list", "")
	u.set("/go/example.com/new/@latest", fmt.Sprintf(`{"Version":%q}`, commit))
	if got := p.get(403, "go", "example.com/new/@latest", tenant); !strings.Contains(got, commit+" is too new") {
		t.Errorf("latest of a new module: %s", got)
	}
}

// Long lists are dated from the top, until enough versions in a row are old.
func TestGoListAsksForFewDates(t *testing.T) {
	u, p, ago := ageProxy(t, nil)
	p.cfg.upstreams.goProxy = u.url + "/go"
	var list strings.Builder
	for i := range 100 {
		fmt.Fprintf(&list, "v1.%d.0\n", i)
		u.set(fmt.Sprintf("/go/example.com/lib/@v/v1.%d.0.mod", i), "", "Last-Modified", ago(map[bool]int{true: 0, false: 30}[i == 99], http.TimeFormat))
	}
	u.set("/go/example.com/lib/@v/list", list.String())
	got := p.get(200, "go", "example.com/lib/@v/list", uuid.New())
	if strings.Contains(got, "v1.99.0") || !strings.Contains(got, "v1.98.0") || !strings.Contains(got, "v1.0.0") {
		t.Errorf("list: %q", got)
	}
	asked := 0
	for i := range 100 {
		asked += u.count(fmt.Sprintf("/go/example.com/lib/@v/v1.%d.0.mod", i))
	}
	if asked != 2*goDatesAtOnce {
		t.Errorf("asked for %d dates", asked)
	}
}

func TestNewCratesWait(t *testing.T) {
	u, p, ago := ageProxy(t, func(p *downloadgate.Policy) { p.Exceptions = []string{"cargo:ours"} })
	p.cfg.upstreams.cratesIndex, p.cfg.upstreams.cratesFiles = u.url+"/index", u.url+"/static"
	tenant := uuid.New()
	for _, name := range []string{"lib", "ours"} {
		lines := ""
		for version, days := range map[string]int{"1.0.0": 30, "1.1.0": 0} {
			data := crateFile(name, version, map[string]string{"Cargo.toml": ""})
			lines += fmt.Sprintf(`{"name":%q,"vers":%q,"cksum":%q,"pubtime":%q}`+"\n", name, version, hexSHA256(data), ago(days, time.RFC3339))
			u.set("/static/crates/"+name+"/"+name+"-"+version+".crate", data)
		}
		u.set(map[string]string{"lib": "/index/3/l/lib", "ours": "/index/ou/rs/ours"}[name], lines)
	}
	if got := p.get(200, "cargo", "index/3/l/lib", tenant); !strings.Contains(got, `"1.0.0"`) || strings.Contains(got, `"1.1.0"`) {
		t.Errorf("index: %s", got)
	}
	p.get(200, "cargo", "api/v1/crates/lib/1.0.0/download", tenant)
	if got := p.get(403, "cargo", "api/v1/crates/lib/1.1.0/download", tenant); !strings.Contains(got, "lib 1.1.0 is too new") || u.count("/static/crates/lib/lib-1.1.0.crate") != 0 {
		t.Errorf("refusal: %s", got)
	}
	if got := p.get(200, "cargo", "index/ou/rs/ours", tenant); !strings.Contains(got, `"1.1.0"`) {
		t.Errorf("exception: %s", got)
	}
	p.get(200, "cargo", "api/v1/crates/ours/1.1.0/download", tenant)
}

// A public library is judged by its own version, not by what it was built with.
func TestScanOfPublicLibraries(t *testing.T) {
	dir := t.TempDir()
	zipped, _ := goZip(t, "github.com/Acme/lib", "v1.0.0", map[string]string{"go.mod": "require old.example/x v0.1.0", "go.sum": "old", "lib.go": "package lib"})
	crate := crateFile("lib", "1.0.0", map[string]string{"Cargo.toml": "[package]", "Cargo.lock": "old", "src/lib.rs": "// lib"})
	scan := func(format, path, data string) string {
		file := filepath.Join(dir, format)
		if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		typ, input, done, err := proxyScanInput(format, path, file)
		if err != nil || typ != format {
			t.Fatalf("%s: %s, %v", format, typ, err)
		}
		t.Cleanup(done)
		return input
	}
	got := map[string]string{}
	zr, err := zip.OpenReader(scan("go", "github.com/!acme/lib/@v/v1.0.0.zip", zipped))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	for _, e := range zr.File {
		r, _ := e.Open()
		text, _ := io.ReadAll(r)
		got[e.Name] = string(text)
	}
	if len(got) != 2 || got["github.com/Acme/lib@v1.0.0/lib.go"] == "" || !strings.Contains(got["securestor-scan/go.mod"], "require github.com/Acme/lib v1.0.0\n") {
		t.Errorf("go: %v", got)
	}

	f, err := os.Open(scan("cargo", "crates/lib/lib-1.0.0.crate", crate))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	clear(got)
	for tr := tar.NewReader(gz); ; {
		e, err := tr.Next()
		if err != nil {
			break
		}
		text, _ := io.ReadAll(tr)
		got[e.Name] = string(text)
	}
	if len(got) != 3 || got["lib-1.0.0/src/lib.rs"] == "" || !strings.Contains(got["securestor-scan/Cargo.lock"], "name = \"lib\"\nversion = \"1.0.0\"") {
		t.Errorf("cargo: %v", got)
	}
}
