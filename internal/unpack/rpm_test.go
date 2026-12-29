package unpack

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/rpm/rpmtest"
)

// The files an RPM package installs are unpacked, also from archives among them, and the
// package stays next to them.
func TestNestedRPM(t *testing.T) {
	for _, compression := range []string{"gzip", "zstd"} {
		dir, out := t.TempDir(), t.TempDir()
		file := filepath.Join(dir, "app-1.0-1.noarch.rpm")
		data := rpmtest.Build("app", "1.0", "1", "noarch", map[string]string{
			"/opt/app/package-lock.json": "{}",
			"/opt/app/more.tar.gz":       string(debtest.Tar(map[string]string{"inner.txt": "x"}, "gz")),
			"/../../escape":              "x",
		}, compression, nil)
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
		found, skipped, err := Nested(context.Background(), file, filepath.Base(file), out)
		if !found || skipped != 0 || err != nil {
			t.Fatalf("%s: %t %d %v", compression, found, skipped, err)
		}
		for _, want := range []string{"app-1.0-1.noarch.rpm", "opt/app/package-lock.json", "opt/app/more.tar.gz/inner.txt"} {
			if _, err := os.Stat(filepath.Join(out, want)); err != nil {
				t.Errorf("%s: %v", compression, err)
			}
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(out), "escape")); err == nil {
			t.Error("a file was written outside the folder")
		}

		// A damaged payload: the scan goes on with the package alone
		empty := t.TempDir()
		if err := os.WriteFile(file, data[:len(data)-40], 0o600); err != nil {
			t.Fatal(err)
		}
		found, _, err = Nested(context.Background(), file, filepath.Base(file), empty)
		left, _ := os.ReadDir(empty)
		if found || err != nil || len(left) != 0 {
			t.Errorf("%s: damaged: %t %v, %d files left", compression, found, err, len(left))
		}
	}
}
