package deb

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/deb/debtest"
)

func read(data []byte) (*Package, error) { return Read(bytes.NewReader(data), int64(len(data))) }

func TestRead(t *testing.T) {
	for _, compression := range []string{"", "gz", "zst"} {
		p, err := read(debtest.Build(debtest.Control("hello", "1:2.0~rc1-3", "amd64"), nil, compression))
		if err != nil {
			t.Fatalf("%q: %v", compression, err)
		}
		if p.Name != "hello" || p.ArtifactVersion() != "1:2.0~rc1-3_amd64" || p.Field("description") != "a test" ||
			strings.HasSuffix(p.Control, "\n") || !strings.HasSuffix(p.Control, "\n Longer text.") {
			t.Errorf("%q: %+v", compression, p)
		}
	}
	// An epoch of 0 is the same version as none
	if p, err := read(debtest.Build(debtest.Control("hello", "0:1.0", "all"), nil, "gz")); err != nil || p.Version != "1.0" {
		t.Errorf("epoch 0: %+v, %v", p, err)
	}

	control := debtest.Control("hello", "1.0", "amd64")
	tar := debtest.Tar(map[string]string{"control": control}, "gz")
	whole := debtest.Build(control, map[string]string{"usr/bin/x": strings.Repeat("x", 5000)}, "")
	for want, data := range map[string][]byte{
		"not a Debian package, or it is damaged": []byte("hello"),
		"or it is damaged":                       whole[:len(whole)-3000],
		"it needs debian-binary":                 debtest.Ar("debian-binary", []byte("2.0\n"), "control.tar.gz", tar),
		"unknown format":                         debtest.Ar("debian-binary", []byte("3.0\n"), "control.tar.gz", tar, "data.tar.gz", tar),
		"cannot be read":                         debtest.Ar("debian-binary", []byte("2.0\n"), "control.tar.lzma", []byte("x"), "data.tar.gz", tar),
		"no control file":                        debtest.Ar("debian-binary", []byte("2.0\n"), "control.tar.gz", debtest.Tar(map[string]string{"md5sums": ""}, "gz"), "data.tar.gz", tar),
		"invalid package name":                   debtest.Build(debtest.Control("../x", "1.0", "amd64"), nil, "gz"),
		"invalid version":                        debtest.Build(debtest.Control("hello", "1.0_2", "amd64"), nil, "gz"),
		"invalid architecture":                   debtest.Build(debtest.Control("hello", "1.0", "a/b"), nil, "gz"),
		"has an empty line":                      debtest.Build(control+"\nPackage: evil\nVersion: 9\nArchitecture: amd64\n", nil, "gz"),
		`has the field "filename"`:               debtest.Build(control+"Filename: pool/x\n", nil, "gz"),
		`has the field "version" twice`:          debtest.Build(control+"version: 9\n", nil, "gz"),
		"is not a field":                         debtest.Build(control+"what\n", nil, "gz"),
	} {
		if _, err := read(data); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want one with %q", err, want)
		}
	}
}

func TestPoolPath(t *testing.T) {
	for path, v := range map[string][2]string{
		"pool/hello/0/hello_1.0-1_amd64.deb":  {"hello", "1.0-1_amd64"},
		"pool/g++/4/g++_13.2~x+y_arm64.deb":   {"g++", "4:13.2~x+y_arm64"},
		"pool/lib-x.y/12/lib-x.y_1.0_all.deb": {"lib-x.y", "12:1.0_all"},
	} {
		if got := PoolPath(v[0], v[1]); got != path {
			t.Errorf("PoolPath(%v) = %s, want %s", v, got, path)
		}
		if name, version, ok := ParsePoolPath(path); !ok || name != v[0] || version != v[1] {
			t.Errorf("ParsePoolPath(%s) = %s, %s, %t", path, name, version, ok)
		}
	}
	for _, bad := range []string{"pool/hello/0/other_1.0_all.deb", "pool/hello/hello_1.0_all.deb", "pool/hello/0/hello_1.0_all", "pool/hello/0/hello_1:1.0_all.deb"} {
		if _, _, ok := ParsePoolPath(bad); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestIndex(t *testing.T) {
	entries := []Entry{
		{Component: "main", Name: "tool", Version: "1.0_riscv64", Control: "Package: tool", Size: 5, SHA256: "aa"},
		{Component: "main", Name: "data", Version: "1.0_all", Control: "Package: data", Size: 7, SHA256: "bb"},
		{Component: "extra", Name: "more", Version: "1.0_amd64", Control: "Package: more", Size: 9, SHA256: "cc"},
	}
	x, err := Build(entries)
	if err != nil {
		t.Fatal(err)
	}
	const data = "Package: data\nFilename: pool/data/0/data_1.0_all.deb\nSize: 7\nSHA256: bb\n\n"
	for path, want := range map[string]string{
		"main/binary-riscv64/Packages": data + "Package: tool\nFilename: pool/tool/0/tool_1.0_riscv64.deb\nSize: 5\nSHA256: aa\n\n",
		"main/binary-amd64/Packages":   data,
		"main/binary-all/Packages":     data,
		"extra/binary-all/Packages":    "",
	} {
		if got, ok := x.Get(path); !ok || string(got) != want {
			t.Errorf("%s: %t %q", path, ok, got)
		}
	}
	release := string(x.Release("debs", "stable", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
	if !strings.HasPrefix(release, "Origin: SecureStor\nLabel: debs\nSuite: stable\nCodename: stable\nDate: Fri, 02 Jan 2026 03:04:05 UTC\n"+
		"Architectures: all amd64 arm64 riscv64\nComponents: extra main\nAcquire-By-Hash: yes\nSHA256:\n ") {
		t.Errorf("release:\n%s", release)
	}
	for _, l := range strings.Split(strings.TrimSpace(release[strings.Index(release, "SHA256:\n")+8:]), "\n") {
		f := strings.Fields(l)
		byName, ok := x.Get(f[2])
		byHash, ok2 := x.Get(f[2][:strings.LastIndex(f[2], "/")] + "/by-hash/SHA256/" + f[0])
		if !ok || !ok2 || !bytes.Equal(byName, byHash) {
			t.Errorf("%s is not served by its hash", f[2])
		}
	}

	entries[0], entries[2] = entries[2], entries[0]
	if y, _ := Build(entries); y.sums != x.sums {
		t.Error("the order of the entries changes the index")
	}
}
