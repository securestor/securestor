package validation

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateArchiveContentFindsBombsWithoutExtensions(t *testing.T) {
	dir := t.TempDir()
	limits := DefaultDecompressionLimits()

	// gzip of 50 MB of zeros: ratio ~1000x, no file extension
	var gz bytes.Buffer
	w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	w.Write(make([]byte, 50<<20))
	w.Close()
	bomb := filepath.Join(dir, "blob-sha256-abc")
	os.WriteFile(bomb, gz.Bytes(), 0o600)
	if err := ValidateArchiveContent(bomb, limits); err == nil {
		t.Fatal("gzip bomb without extension passed")
	}

	// A normal zip (a JAR, say) passes
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("META-INF/MANIFEST.MF")
	f.Write([]byte("Manifest-Version: 1.0\n"))
	zw.Close()
	jar := filepath.Join(dir, "artifact-1-2")
	os.WriteFile(jar, zb.Bytes(), 0o600)
	if err := ValidateArchiveContent(jar, limits); err != nil {
		t.Fatalf("normal zip refused: %v", err)
	}

	// Not an archive
	plain := filepath.Join(dir, "readme")
	os.WriteFile(plain, []byte("hello"), 0o600)
	if err := ValidateArchiveContent(plain, limits); err != nil {
		t.Fatalf("plain file refused: %v", err)
	}
}
