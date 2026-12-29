package scanner

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/conan"
)

// conanBundle is a stored revision of the first reference with the others built in.
func conanBundle(t *testing.T, refs ...string) string {
	t.Helper()
	var list []conan.Ref
	for _, s := range refs {
		r, ok := conan.ParseRef(s)
		if !ok {
			t.Fatal(s)
		}
		list = append(list, r)
	}
	path := filepath.Join(t.TempDir(), "bundle.tar")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	lock := conan.Lock(list)
	if err := tw.WriteHeader(&tar.Header{Name: conan.LockFile, Mode: 0o644, Size: int64(len(lock)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(lock)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConanComponents(t *testing.T) {
	comps, err := conanComponents(conanBundle(t, "libcurl/7.68.0@acme/stable", "mbedtls/2.16.0", "ours/1.0"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(componentSBOM(comps))
	for _, want := range []string{
		`"cpe":"cpe:2.3:a:haxx:curl:7.68.0:*:*:*:*:*:*:*"`,
		`"cpe":"cpe:2.3:a:arm:mbed_tls:2.16.0:*:*:*:*:*:*:*"`,
		`"purl":"pkg:conan/libcurl@7.68.0?channel=stable\u0026user=acme"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("no %s in %s", want, doc)
		}
	}
	if strings.Contains(doc, "ours") {
		t.Error("a library without other names is listed twice")
	}
	damaged := filepath.Join(t.TempDir(), "x.tar")
	if err := os.WriteFile(damaged, []byte(strings.Repeat("x", 2000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := conanComponents(damaged); err == nil {
		t.Error("a damaged file is reported as a package without libraries")
	}
}
