package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A package's links could point at the server's files or at /dev/zero.
func TestUnpackLeavesLinksOut(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "p.tgz")
	f, _ := os.Create(tgz)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, h := range []tar.Header{
		{Name: "package/package.json", Typeflag: tar.TypeSymlink, Linkname: "/dev/zero"},
		{Name: "package/hard", Typeflag: tar.TypeLink, Linkname: "/etc/hostname"},
		{Name: "out", Typeflag: tar.TypeSymlink, Linkname: dir},
		{Name: "../escaped", Typeflag: tar.TypeReg, Size: 1},
		{Name: "/absolute", Typeflag: tar.TypeReg, Size: 1},
		{Name: "package/index.js", Typeflag: tar.TypeReg, Size: 1},
		{Name: "package/index.js", Typeflag: tar.TypeReg, Size: 1},
	} {
		h.Mode = 0o777
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = tw.Write([]byte("x"))
		}
	}
	tw.Close()
	gz.Close()
	f.Close()

	zipped := filepath.Join(dir, "p.whl")
	f, _ = os.Create(zipped)
	zw := zip.NewWriter(f)
	link := &zip.FileHeader{Name: "package/link"}
	link.SetMode(fs.ModeSymlink | 0o777)
	w, _ := zw.CreateHeader(link)
	_, _ = w.Write([]byte("/etc/passwd"))
	for _, name := range []string{"../escaped", "package/index.js"} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte("x"))
	}
	zw.Close()
	f.Close()

	for name, unpack := range map[string]func(out string) error{
		"tar.gz": func(out string) error { return unpackTarGz(tgz, out) },
		"zip":    func(out string) error { return unpackZip(zipped, out) },
	} {
		parent := t.TempDir()
		out := filepath.Join(parent, "out")
		_ = os.Mkdir(out, 0o700)
		if err := unpack(out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		_ = filepath.WalkDir(parent, func(p string, d fs.DirEntry, _ error) error {
			if !d.IsDir() {
				rel, _ := filepath.Rel(out, p)
				got = append(got, rel)
			}
			return nil
		})
		if len(got) != 1 || got[0] != "package/index.js" {
			t.Errorf("%s: %v", name, got)
		}
	}
	if _, err := NewNPMPackageScanner().extractNPMPackage(tgz); err == nil {
		t.Error("a linked package.json was read")
	}
}
