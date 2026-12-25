package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func zipWith(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, data := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(data)
	}
	w.Close()
	return b.Bytes()
}

// Stand-ins for Syft and Grype: "Syft" lists the files it is given, "Grype" reports each
// package-lock.json among them.
func TestArchivesInsideAPackageAreScanned(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"syft":  "#!/bin/sh\n[ \"$1\" = version ] && exit\necho a warning >&2\nfind \"$1\" -type f\n",
		"grype": "#!/bin/sh\n[ \"$1\" = version ] && exit\nn=$(grep -c package-lock.json \"${1#sbom:}\")\nprintf '{\"matches\":['\ni=0; while [ $i -lt $n ]; do [ $i -gt 0 ] && printf ,; printf '{\"vulnerability\":{\"id\":\"CVE-2020-%d\",\"severity\":\"High\"},\"artifact\":{\"name\":\"minimist\",\"version\":\"1.2.0\"}}' $((1000+i)); i=$((i+1)); done\nprintf ']}'\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := grypeDB
	t.Cleanup(func() { grypeDB = old })
	UseGrypeDB(GrypeDBState{Ready: true, Built: time.Now()})
	s := &SyftScanner{syftPath: filepath.Join(bin, "syft"), grypePath: filepath.Join(bin, "grype")}
	lock := map[string][]byte{"package-lock.json": []byte("{}")}
	for _, c := range []struct {
		name  string
		inner []byte
		found int
		gap   bool
	}{
		{"found", zipWith(t, lock), 2, false},
		{"bomb", zipWith(t, map[string][]byte{"zeros": make([]byte, 20<<20)}), 1, true},
	} {
		p := writeArtifactTemp(t, zipWith(t, map[string][]byte{"app/package-lock.json": []byte("{}"), "tools.zip": c.inner}))
		res, err := s.ScanWithMetadata(context.Background(), p, "generic", map[string]interface{}{"original_filename": "release.zip"})
		if err != nil {
			t.Fatal(c.name, err)
		}
		msg, gap := res.Metadata[ScanErrorMetadataKey].(string)
		if len(res.Vulnerabilities) != c.found || gap != c.gap || gap && !strings.Contains(msg, "not scanned") {
			t.Errorf("%s: %d findings, %v", c.name, len(res.Vulnerabilities), res.Metadata)
		}
		if entries, _ := os.ReadDir(filepath.Dir(p)); len(entries) != 1 {
			t.Errorf("%s left files behind: %v", c.name, entries)
		}
	}
}

func TestLinkedPackageJSONIsNotRead(t *testing.T) {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	if err := w.WriteHeader(&tar.Header{Name: "package/package.json", Typeflag: tar.TypeSymlink, Linkname: "/dev/zero"}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	gz.Close()
	if _, err := NewNPMPackageScanner().extractNPMPackage(context.Background(), writeArtifactTemp(t, b.Bytes())); err == nil {
		t.Error("a linked package.json was read")
	}
}
