package registry

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

// The web interface gets what a client published, and not the encrypted file.
func TestOpenContentDecrypts(t *testing.T) {
	f := newFixture(t)
	f.svc.Sealer = testSealer()
	tgz := testTGZ(strings.Repeat("package content ", 5000))
	f.expect(f.do("PUT", "/npm/js/util", "key-a:rw", bytes.NewReader(npmPublishBody("util", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}))), 201)
	a := f.scanned[0]
	content, packed, ok, err := f.svc.OpenContent(t.Context(), a)
	if err != nil || !ok || packed {
		t.Fatal(packed, ok, err)
	}
	defer content.Close()
	if got, err := io.ReadAll(io.NewSectionReader(content, 0, content.Size())); err != nil || !bytes.Equal(got, tgz) {
		t.Errorf("%d bytes, %v", len(got), err)
	}
	a.Metadata["registry"] = "upload"
	if _, _, ok, err := f.svc.OpenContent(t.Context(), a); ok || err != nil {
		t.Errorf("an uploaded file: %t, %v", ok, err)
	}
}

func TestUploadPathsStayInFolder(t *testing.T) {
	d := DirUploads{Dir: "/data/uploads"}
	if data, meta := d.paths("ab-1"); data != "/data/uploads/ab-1.data" || meta != "/data/uploads/ab-1.json" {
		t.Error(data, meta)
	}
	if data, meta := d.paths("../../x"); data != "/data/uploads/x.data" || meta != "/data/uploads/x.json" {
		t.Error(data, meta)
	}
}
