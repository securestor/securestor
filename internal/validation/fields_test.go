package validation

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

func TestArtifactFields(t *testing.T) {
	long := func(n int) string { return strings.Repeat("é", n) } // counted in characters, not bytes
	for _, c := range []struct {
		what, name, version, license string
		tags                         []string
		ok                           bool
	}{
		{"plain", "lib", "1.0", "MIT", []string{"a"}, true},
		{"longest", long(255), long(255), long(100), []string{long(100)}, true},
		{"spaces inside", "my model", "1 rc", "", nil, true},
		{"blank name", "   ", "1.0", "", nil, false},
		{"blank version", "lib", "\t", "", nil, false},
		{"long name", long(256), "1.0", "", nil, false},
		{"long version", "lib", long(256), "", nil, false},
		{"long license", "lib", "1.0", long(101), nil, false},
		{"long tag", "lib", "1.0", "", []string{"ok", long(101)}, false},
		{"blank tag", "lib", "1.0", "", []string{" "}, false},
		{"NUL", "li\x00b", "1.0", "", nil, false},
		{"newline", "lib", "1.0\n", "", nil, false},
		{"bad UTF-8", "li\xffb", "1.0", "", nil, false},
	} {
		if err := ArtifactFields(c.name, c.version, c.license, c.tags); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

func TestIsZipBomb(t *testing.T) {
	build := func(size, files int) []byte {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for range files {
			w, _ := zw.Create("a..b/f")
			_, _ = w.Write(make([]byte, size))
		}
		zw.Close()
		return buf.Bytes()
	}
	check := func(b []byte) error {
		return IsZipBomb(bytes.NewReader(b), int64(len(b)), DefaultDecompressionLimits())
	}
	if check(build(20<<20, 1)) == nil {
		t.Error("20 MiB of zeros accepted")
	}
	if err := check(build(1, 12000)); err != nil {
		t.Errorf("a JAR with many files refused: %v", err)
	}
	if err := check([]byte("PK\x03\x04 broken")); err != nil {
		t.Errorf("not a zip: %v", err)
	}
	// A size chosen to make the sum negative
	b := build(1, 1)
	i := bytes.LastIndex(b, []byte("PK\x01\x02"))
	copy(b[i+24:], []byte{0xfe, 0xff, 0xff, 0xff})
	limits := DefaultDecompressionLimits()
	limits.MaxFileSize = 1 << 30
	if IsZipBomb(bytes.NewReader(b), int64(len(b)), limits) == nil {
		t.Error("false huge size accepted")
	}
}
