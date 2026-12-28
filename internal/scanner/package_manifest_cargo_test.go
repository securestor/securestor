package scanner

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestManifestComponentsOfCrates(t *testing.T) {
	write := func(files ...[2]string) string {
		p := filepath.Join(t.TempDir(), "x.crate")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for _, x := range files {
			_ = tw.WriteHeader(&tar.Header{Name: x[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(x[1]))})
			_, _ = tw.Write([]byte(x[1]))
		}
		tw.Close()
		gz.Close()
		return p
	}
	purls := func(p string) string {
		var out []string
		for _, c := range manifestComponents(context.Background(), p) {
			out = append(out, c.PURL)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	const cargo = `[package]
name = "lib"
version = "1.0.0"
[dependencies]
range = "1.2"
[dependencies.exact]
version = "=2.0.1"
[dependencies.alias]
version = "= 3.0.0"
package = "real"
[target.'cfg(unix)'.dependencies.nix]
version = "=0.20.0"
`
	if got := purls(write([2]string{"lib-1.0.0/Cargo.toml", cargo}, [2]string{"lib-1.0.0/src/lib.rs", ""})); got != "pkg:cargo/exact@2.0.1 pkg:cargo/lib@1.0.0 pkg:cargo/nix@0.20.0 pkg:cargo/real@3.0.0" {
		t.Errorf("crate: %s", got)
	}
	// An npm package with Rust code is still an npm package
	if got := purls(write([2]string{"package/Cargo.toml", cargo}, [2]string{"package/package.json", `{"name":"n","version":"1.0.0"}`})); got != "pkg:npm/n@1.0.0" {
		t.Errorf("npm package: %s", got)
	}
}
