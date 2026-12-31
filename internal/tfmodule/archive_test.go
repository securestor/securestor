package tfmodule

import (
	"archive/tar"
	"bytes"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestFromArchive(t *testing.T) {
	link := func(name, to string) tar.Header {
		return tar.Header{Name: "vpc-1a2b/" + name, Linkname: to, Typeflag: tar.TypeSymlink}
	}
	file := func(name string) tar.Header { return tar.Header{Name: "vpc-1a2b/" + name} }
	src := pack(t,
		tar.Header{Name: "vpc-1a2b/", Typeflag: tar.TypeDir},
		file("main.tf"), file("shared/common.tf"), file("shared/deep/x.tf"), file("modules/a/main.tf"),
		file("test/src/go.mod"), file("tests/a.tftest.hcl"), file(".github/workflows/ci.yml"), file(".terraform-docs.yml"), file("modules/test/main.tf"),
		link("modules/a/common.tf", "../../shared/common.tf"), // a file
		link("modules/b", "../shared"),                        // a folder
		link("modules/c.tf", "b/common.tf"),                   // through a link to a folder
		link("chain.tf", "modules/c.tf"),                      // to a link
		link("outside.tf", "../../etc/passwd"), link("absolute.tf", "/etc/passwd"), link("missing.tf", "none.tf"),
		link("loop1", "loop2"), link("loop2", "loop1"), link("self/again", ".."), link("shared/up", ".."),
	)
	var out bytes.Buffer
	if err := FromArchive(bytes.NewReader(src), &out); err != nil {
		t.Fatal(err)
	}
	packed := bytes.Clone(out.Bytes())
	if err := Check(bytes.NewReader(packed)); err != nil {
		t.Errorf("the result is not a module: %v", err)
	}
	got := map[string]bool{}
	if err := Walk(bytes.NewReader(packed), func(name string, _ int64, _ io.Reader) error { got[name] = true; return nil }); err != nil {
		t.Fatal(err)
	}
	want := []string{".terraform-docs.yml", "chain.tf", "main.tf", "modules/a/common.tf", "modules/a/main.tf", "modules/b/common.tf", "modules/b/deep/x.tf",
		"modules/c.tf", "modules/test/main.tf", "shared/common.tf", "shared/deep/x.tf"}
	if names := slices.Sorted(maps.Keys(got)); !slices.Equal(names, want) {
		t.Errorf("files\n%v, want\n%v", names, want)
	}
}

func TestFromArchiveKeepsContentAndRefusesTooMuch(t *testing.T) {
	var big []tar.Header
	for _, d := range []string{"a", "b"} {
		for i := range 120 {
			big = append(big, tar.Header{Name: "m/" + d + "/" + strings.Repeat("f", i+1)})
		}
	}
	for i := range 120 { // each leads to all files of a folder
		big = append(big, tar.Header{Name: "m/l/" + strings.Repeat("l", i+1), Linkname: "../a", Typeflag: tar.TypeSymlink})
	}
	if err := FromArchive(bytes.NewReader(pack(t, big...)), io.Discard); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("links that multiply the files: %v", err)
	}
	if err := FromArchive(strings.NewReader("<html>"), io.Discard); err == nil {
		t.Error("accepted a page that is no archive")
	}
}
