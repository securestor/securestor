package unpack

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/securestor/securestor/internal/deb/debtest"
)

// The files a Debian package installs are unpacked, also from archives among them, and the
// package stays next to them.
func TestNestedDebianPackage(t *testing.T) {
	for _, compression := range []string{"", "gz", "zst"} {
		dir, out := t.TempDir(), t.TempDir()
		file := filepath.Join(dir, "app_1.0_amd64.deb")
		data := debtest.Build(debtest.Control("app", "1.0", "amd64"), map[string]string{
			"./opt/app/package-lock.json": "{}",
			"./opt/app/more.tar.zst":      string(debtest.Tar(map[string]string{"inner.txt": "x"}, "zst")),
			"./../../escape":              "x",
		}, compression)
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		// Staged as a link when the package is on another file system
		staged := filepath.Join(t.TempDir(), filepath.Base(file))
		if err := os.Symlink(file, staged); err != nil {
			t.Fatal(err)
		}
		found, skipped, err := Nested(context.Background(), staged, filepath.Base(file), out)
		if !found || skipped != 0 || err != nil {
			t.Fatalf("%q: %t %d %v", compression, found, skipped, err)
		}
		tarName := "data.tar"
		if compression != "" {
			tarName += "." + compression
		}
		for _, want := range []string{"app_1.0_amd64.deb", tarName + "/opt/app/package-lock.json", tarName + "/opt/app/more.tar.zst/inner.txt"} {
			if _, err := os.Stat(filepath.Join(out, want)); err != nil {
				t.Errorf("%q: %v", compression, err)
			}
		}
		if st, err := os.Lstat(filepath.Join(out, "app_1.0_amd64.deb")); err != nil || !st.Mode().IsRegular() || st.Size() != int64(len(data)) {
			t.Errorf("%q: the package is not a copy: %v %v", compression, st, err)
		}
	}
}

func TestDamagedAr(t *testing.T) {
	good := debtest.Ar("a", []byte("abc"), "b/", []byte("de"))
	open := func(data []byte) ([]ArMember, error) {
		file := filepath.Join(t.TempDir(), "x")
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return ArMembers(f, int64(len(data)))
	}
	if m, err := open(good); err != nil || len(m) != 2 || m[1].Name != "b" || m[1].Size != 2 {
		t.Fatalf("%+v %v", m, err)
	}
	for i, bad := range [][]byte{nil, []byte("!<arch>"), good[:30], good[:len(good)-1], append(append([]byte{}, good...), "junk"...)} {
		if m, err := open(bad); err == nil {
			t.Errorf("%d: accepted: %+v", i, m)
		}
	}
}
