package crate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func tgz(t *testing.T, files ...*tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range files {
		content := h.PAXRecords["test"]
		h.PAXRecords, h.Mode, h.Size = nil, 0o644, int64(len(content))
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(content))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func file(name, content string) *tar.Header {
	return &tar.Header{Name: name, Typeflag: tar.TypeReg, PAXRecords: map[string]string{"test": content}}
}

func TestCheck(t *testing.T) {
	const manifest = "[package]\nname = \"my-lib\"\nversion = \"1.0.0\"\n"
	good := file("my-lib-1.0.0/Cargo.toml", manifest)
	if err := Check(bytes.NewReader(tgz(t, good, file("my-lib-1.0.0/src/lib.rs", ""))), "my-lib", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	for want, data := range map[string][]byte{
		"not a gzipped tarball": []byte("hello"),
		"no Cargo.toml":         tgz(t, file("my-lib-1.0.0/src/lib.rs", "")),
		"not in the folder":     tgz(t, file("my-lib-1.0.0/Cargo.toml", manifest), file("my-lib-1.0.0/../x", "")),
		"not in the folder \"":  tgz(t, file("other/Cargo.toml", manifest)),
		"not a regular file":    tgz(t, &tar.Header{Name: "my-lib-1.0.0/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}),
		"is for other 1.0.0":    tgz(t, file("my-lib-1.0.0/Cargo.toml", strings.Replace(manifest, "my-lib", "other", 1))),
		"invalid Cargo.toml":    tgz(t, file("my-lib-1.0.0/Cargo.toml", "[package")),
		"larger than":           tgz(t, file("my-lib-1.0.0/Cargo.toml", strings.Repeat("#\n", maxManifest))),
		"more than one":         tgz(t, file("my-lib-1.0.0/Cargo.toml", manifest), file("my-lib-1.0.0/Cargo.toml", manifest)),
	} {
		if err := Check(bytes.NewReader(data), "my-lib", "1.0.0"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want one with %q", err, want)
		}
	}
}

func TestNamesAndVersions(t *testing.T) {
	for name, want := range map[string]string{"a": "1/a", "ab": "2/ab", "abc": "3/a/abc", "serde": "se/rd/serde", "": ""} {
		if got := IndexPath(name); got != want {
			t.Errorf("IndexPath(%q) = %q, want %q", name, got, want)
		}
	}
	for v, want := range map[string]bool{"1.2.3": true, "1.2.3-beta.1+b.2": true, "1.2": false, "v1.2.3": false, "01.2.3": false, "": false, "1.2.3\n": false} {
		if got := ValidVersion(v); got != want {
			t.Errorf("ValidVersion(%q) = %t", v, got)
		}
	}
	for n, want := range map[string]bool{"serde_json": true, "1x": false, "a/b": false, "é": false, strings.Repeat("a", 65): false} {
		if got := ValidName(n); got != want {
			t.Errorf("ValidName(%q) = %t", n, got)
		}
	}
	if Canonical("Serde_JSON") != Canonical("serde-json") {
		t.Error("names that differ in case and _ are not equal")
	}
}

func request(meta string, size uint32) *bytes.Buffer {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(meta)))
	b.WriteString(meta)
	_ = binary.Write(&b, binary.LittleEndian, size)
	return &b
}

func TestReadPublishAndEntry(t *testing.T) {
	p, size, err := ReadPublish(request(`{"name":"lib","vers":"1.0.0","deps":[
		{"name":"serde","version_req":"^1","features":["derive"],"optional":true,"default_features":true,"target":null,"kind":"normal","registry":"https://github.com/rust-lang/crates.io-index"},
		{"name":"inner","version_req":"=2.0.0","default_features":true,"kind":null,"explicit_name_in_toml":"core"}],
		"features":{"default":["std"],"std":[],"full":["dep:serde"]},"links":null,"rust_version":"1.70"}`, 42))
	if err != nil || size != 42 {
		t.Fatal(size, err)
	}
	raw, _ := json.Marshal(p.Entry("ab"))
	const want = `{"name":"lib","vers":"1.0.0","deps":[` +
		`{"name":"serde","req":"^1","features":["derive"],"optional":true,"default_features":true,"target":null,"kind":"normal","registry":"https://github.com/rust-lang/crates.io-index"},` +
		`{"name":"core","req":"=2.0.0","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal","registry":null,"package":"inner"}],` +
		`"cksum":"ab","features":{"default":["std"],"std":[]},"yanked":false,"v":2,"features2":{"full":["dep:serde"]},"rust_version":"1.70"}`
	if string(raw) != want {
		t.Errorf("entry\n%s\nwant\n%s", raw, want)
	}
	for _, r := range []*bytes.Buffer{
		bytes.NewBufferString("x"),
		bytes.NewBuffer([]byte{255, 255, 255, 255}),
		request(`{`, 1),
		request(`{"name":"../x","vers":"1.0.0"}`, 1),
		request(`{"name":"x","vers":"1"}`, 1),
		request(`{"name":"x","vers":"1.0.0","deps":[{"name":"y","version_req":"1","kind":"odd"}]}`, 1),
	} {
		if _, _, err := ReadPublish(r); err == nil {
			t.Errorf("accepted %q", r)
		}
	}
}
