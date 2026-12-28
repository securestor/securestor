package gomodule

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

type entry struct {
	name, content string
	mode          fs.FileMode
}

func makeZip(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func build(t *testing.T, data []byte, path, version string) (*Module, []string, error) {
	t.Helper()
	dst, err := os.CreateTemp(t.TempDir(), "*.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	m, err := Build(dst, bytes.NewReader(data), int64(len(data)), path, version)
	if err != nil {
		return nil, nil, err
	}
	zr, err := zip.OpenReader(dst.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return m, names, nil
}

const mod = "module example.com/m\n\ngo 1.21\n"

func TestBuildLeavesOutWhatGoLeavesOut(t *testing.T) {
	const p = "example.com/m@v1.0.0/"
	clean := makeZip(t, entry{name: p + "go.mod", content: mod}, entry{name: p + "m.go", content: "package m\n"})
	archive := makeZip(t,
		entry{name: p},
		entry{name: p + "go.mod", content: mod},
		entry{name: p + "link", content: "m.go", mode: fs.ModeSymlink | 0o777},
		entry{name: p + "m.go", content: "package m\n"},
		entry{name: p + "nested/go.mod", content: "module example.com/m/nested\n"},
		entry{name: p + "nested/n.go", content: "package nested\n"},
		entry{name: p + "vendor/example.com/x/x.go", content: "package x\n"},
	)
	want, _, err := build(t, clean, "example.com/m", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	got, names, err := build(t, archive, "example.com/m", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if got.Sum != want.Sum || got.GoModSum != want.GoModSum || !strings.HasPrefix(got.Sum, "h1:") {
		t.Errorf("sums %s %s, want %s %s", got.Sum, got.GoModSum, want.Sum, want.GoModSum)
	}
	if strings.Join(names, " ") != p+"go.mod "+p+"m.go" {
		t.Errorf("files = %v", names)
	}
}

func TestBuildWithoutGoMod(t *testing.T) {
	m, _, err := build(t, makeZip(t, entry{name: "example.com/m@v2.0.0+incompatible/m.go", content: "package m\n"}), "example.com/m", "v2.0.0+incompatible")
	if err != nil {
		t.Fatal(err)
	}
	if string(m.GoMod) != "module example.com/m\n" {
		t.Errorf("go.mod = %q", m.GoMod)
	}
}

func TestBuildRefuses(t *testing.T) {
	const p = "example.com/m@v1.0.0/"
	for name, c := range map[string]struct {
		data          []byte
		path, version string
		want          string
	}{
		"not a zip":          {[]byte("hello"), "example.com/m", "v1.0.0", "not a zip"},
		"empty":              {makeZip(t), "example.com/m", "v1.0.0", "no files"},
		"other folder":       {makeZip(t, entry{name: "m-1.0.0/go.mod", content: mod}), "example.com/m", "v1.0.0", "git archive --prefix"},
		"parent folder":      {makeZip(t, entry{name: p + "../x.go"}), "example.com/m", "v1.0.0", "x.go"},
		"other module":       {makeZip(t, entry{name: p + "go.mod", content: "module example.com/other\n"}), "example.com/m", "v1.0.0", `"example.com/other"`},
		"bad go.mod":         {makeZip(t, entry{name: p + "go.mod", content: "module (\n"}), "example.com/m", "v1.0.0", "invalid go.mod"},
		"no module line":     {makeZip(t, entry{name: p + "go.mod", content: "go 1.21\n"}), "example.com/m", "v1.0.0", "no module line"},
		"huge go.mod":        {makeZip(t, entry{name: p + "go.mod", content: strings.Repeat("//\n", MaxGoMod)}), "example.com/m", "v1.0.0", "larger than"},
		"same name twice":    {makeZip(t, entry{name: p + "a.go"}, entry{name: p + "A.go"}), "example.com/m", "v1.0.0", "case-insensitive"},
		"+incompatible":      {makeZip(t, entry{name: "example.com/m@v2.0.0+incompatible/go.mod", content: mod}), "example.com/m", "v2.0.0+incompatible", "/v2"},
		"major version":      {nil, "example.com/m", "v2.0.0", "v2"},
		"no leading v":       {nil, "example.com/m", "1.0.0", "not a semantic version"},
		"short version":      {nil, "example.com/m", "v1.0", "v1.0.0"},
		"path without a dot": {nil, "m", "v1.0.0", "dot"},
	} {
		_, _, err := build(t, c.data, c.path, c.version)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one with %q", name, err, c.want)
		}
	}
}

func TestVersions(t *testing.T) {
	const pseudo = "v1.3.1-0.20240102030405-abcdef123456"
	all := []string{"v1.10.0", pseudo, "v1.2.0", "v2.0.0-rc.1", "bogus"}
	if got := strings.Join(Listed(all), " "); got != "v1.2.0 v1.10.0 v2.0.0-rc.1" {
		t.Errorf("Listed = %s", got)
	}
	for _, c := range []struct {
		in   []string
		want string
	}{
		{all, "v1.10.0"},
		{[]string{pseudo, "v1.0.0-beta.2", "v1.0.0-beta.10"}, "v1.0.0-beta.10"},
		{[]string{pseudo}, pseudo},
		{nil, ""},
	} {
		if got := Latest(c.in); got != c.want {
			t.Errorf("Latest(%v) = %q, want %q", c.in, got, c.want)
		}
	}
	meta := (&Module{Path: "example.com/m/v2", Version: pseudo}).Metadata(time.Now())
	if meta[MetaTime] != "2024-01-02T03:04:05Z" || meta["original_filename"] != "m-"+pseudo+".zip" {
		t.Errorf("metadata = %v", meta)
	}
}
