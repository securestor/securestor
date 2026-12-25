package unpack

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name string
	data []byte
}

func zipOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, e := range entries {
		f, err := w.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func tgzOf(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	for _, e := range entries {
		if err := w.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	gz.Close()
	return b.Bytes()
}

// expandAll runs Nested and lists the files it wrote.
func expandAll(t *testing.T, name string, data []byte) (bool, int, []string) {
	t.Helper()
	parent := t.TempDir()
	file, dir := filepath.Join(parent, name), filepath.Join(parent, "content")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	found, skipped, err := Nested(context.Background(), file, name, dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	_ = filepath.WalkDir(parent, func(p string, d fs.DirEntry, _ error) error {
		if !d.IsDir() && p != file {
			rel, _ := filepath.Rel(dir, p)
			files = append(files, rel)
		}
		return nil
	})
	if after, err := os.ReadFile(file); err != nil || !bytes.Equal(after, data) {
		t.Error("the package itself changed")
	}
	return found, skipped, files
}

func TestNested(t *testing.T) {
	lock := entry{"package-lock.json", []byte("{}")}
	inner := zipOf(t, lock)
	for name, c := range map[string]struct {
		file    string
		data    []byte
		found   bool
		skipped int
		files   string
	}{
		"in a zip":          {"a.zip", zipOf(t, entry{"lib/x.ZIP", inner}, entry{"readme", nil}), true, 0, "lib/x.ZIP/package-lock.json readme"},
		"in a tarball":      {"a.tar.gz", tgzOf(t, entry{"x.tgz", tgzOf(t, lock)}, entry{"y.whl", inner}), true, 0, "x.tgz/package-lock.json y.whl/package-lock.json"},
		"three deep":        {"a.zip", zipOf(t, entry{"b.zip", zipOf(t, entry{"c.tgz", tgzOf(t, entry{"d.zip", inner})})}), true, 0, "b.zip/c.tgz/d.zip/package-lock.json"},
		"nothing inside":    {"a.zip", inner, false, 0, ""},
		"not an archive":    {"a.zip", []byte("PK\x03\x04nonsense"), false, 0, ""},
		"another file type": {"a.bin", zipOf(t, entry{"x.zip", inner}), false, 0, ""},
		"Java is Syft's":    {"a.zip", zipOf(t, entry{"x.jar", inner}), false, 0, ""},
		"damaged":           {"a.zip", zipOf(t, entry{"bad.zip", []byte("PK\x03\x04bad")}, entry{"text.zip", []byte("hello")}, entry{"x.zip", inner}), true, 0, "bad.zip text.zip x.zip/package-lock.json"},
		"escapes":           {"a.zip", zipOf(t, entry{"x.zip", zipOf(t, entry{"../../../up", nil}, entry{"/abs", nil}, lock)}), true, 0, "x.zip/package-lock.json"},
		"file and folder":   {"a.zip", zipOf(t, entry{"x.zip", zipOf(t, entry{"a", nil}, entry{"a/b", nil})}), true, 0, "x.zip"},
		"bomb":              {"a.zip", zipOf(t, entry{"bomb.zip", zipOf(t, entry{"zeros", make([]byte, 20<<20)})}, entry{"x.zip", inner}), true, 1, "bomb.zip x.zip/package-lock.json"},
	} {
		t.Run(name, func(t *testing.T) {
			found, skipped, files := expandAll(t, c.file, c.data)
			if found != c.found || skipped != c.skipped || strings.Join(files, " ") != c.files {
				t.Errorf("found %v, skipped %d, files %q", found, skipped, files)
			}
		})
	}
}

func TestNestedLimits(t *testing.T) {
	deep := zipOf(t, entry{"end", nil})
	for range maxDepth + 1 {
		deep = zipOf(t, entry{"x.zip", deep})
	}
	if found, skipped, files := expandAll(t, "a.zip", deep); !found || skipped != 1 || files[0] != strings.Repeat("x.zip/", maxDepth)+"x.zip" {
		t.Errorf("depth: %v %d %v", found, skipped, files)
	}
	inner := zipOf(t, entry{"f", nil})
	many := make([]entry, maxArchives+5)
	for i := range many {
		many[i] = entry{strings.Repeat("d/", i%7) + "n" + string(rune('a'+i%26)) + strings.Repeat("x", i/26) + ".zip", inner}
	}
	if found, skipped, files := expandAll(t, "a.zip", zipOf(t, many...)); !found || skipped != 5 || len(files) != len(many) {
		t.Errorf("number: %v %d %d", found, skipped, len(files))
	}

	// What all of them may write together
	dir := t.TempDir()
	for _, name := range []string{"a.zip", "b.zip", "c.zip"} {
		if err := os.WriteFile(filepath.Join(dir, name), zipOf(t, entry{"f", make([]byte, 1000)}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n := &nested{ctx: context.Background(), bytes: 2500, files: 10, archives: 10}
	if err := n.expand(dir, 1); err != nil || n.skipped != 1 {
		t.Errorf("bytes: %d %v", n.skipped, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 3 {
		t.Errorf("left behind: %v", entries)
	}

	file := filepath.Join(dir, "p.zip")
	if err := os.WriteFile(file, zipOf(t, entry{"a", nil}, entry{"b", nil}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := unpackTo(context.Background(), file, t.TempDir(), 10, 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("files: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Nested(ctx, file, "p.zip", t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
