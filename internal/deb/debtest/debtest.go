// Package debtest makes Debian packages for tests.
package debtest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/klauspost/compress/zstd"
)

// Control is a minimal control file.
func Control(name, version, arch string) string {
	return "Package: " + name + "\nVersion: " + version + "\nArchitecture: " + arch +
		"\nMaintainer: Test <test@example.com>\nDescription: a test\n Longer text.\n"
}

// Build makes a package with the given control file and files, compressed with "gz", "zst" or "".
func Build(control string, files map[string]string, compression string) []byte {
	return Ar(
		"debian-binary", []byte("2.0\n"),
		"control.tar"+suffix(compression), Tar(map[string]string{"./control": control}, compression),
		"data.tar"+suffix(compression), Tar(files, compression),
	)
}

func suffix(compression string) string {
	if compression == "" {
		return ""
	}
	return "." + compression
}

// Tar makes a tar file, or panics.
func Tar(files map[string]string, compression string) []byte {
	var b bytes.Buffer
	var w io.WriteCloser
	switch compression {
	case "gz":
		w = gzip.NewWriter(&b)
	case "zst":
		w, _ = zstd.NewWriter(&b)
	case "":
		w = nopCloser{&b}
	default:
		panic("unknown compression " + compression)
	}
	tw := tar.NewWriter(w)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		must(tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(files[name]))}))
		_, err := tw.Write([]byte(files[name]))
		must(err)
	}
	must(tw.Close())
	must(w.Close())
	return b.Bytes()
}

// Ar makes an ar archive from names (string) and contents ([]byte).
func Ar(members ...any) []byte {
	b := bytes.NewBufferString("!<arch>\n")
	for i := 0; i+1 < len(members); i += 2 {
		data := members[i+1].([]byte)
		fmt.Fprintf(b, "%-16s%-12d%-6d%-6d%-8s%-10d`\n", members[i], 0, 0, 0, "100644", len(data))
		b.Write(data)
		if len(data)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func must(err error) {
	if err != nil {
		panic(err)
	}
}
