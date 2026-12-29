package rpm

import (
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"io"
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/rpm/rpmtest"
)

func read(data []byte) (*Package, error) { return Read(bytes.NewReader(data), int64(len(data))) }

func build(extra rpmtest.Tags) []byte {
	return rpmtest.Build("hello", "1.0", "1.el9", "x86_64", map[string]string{"/usr/bin/hello": "x"}, "gzip", extra)
}

func TestRead(t *testing.T) {
	for want, extra := range map[string]rpmtest.Tags{
		"1.0-1.el9.x86_64":   nil,
		"3:1.0-1.el9.x86_64": {1003: uint32(3)},
		"1.0-1.el9.noarch":   {1003: uint32(0), 1022: "noarch"},
		"1.0~a^b-1.el9.src":  {1001: "1.0~a^b", 1044: nil},
		"1.0-1.el9.nosrc":    {1044: nil, 1051: []uint32{1}},
	} {
		if p, err := read(build(extra)); err != nil || p.Name != "hello" || p.ArtifactVersion() != want {
			t.Errorf("%v, %v, want %s", p, err, want)
		}
	}

	good := build(nil)
	swapped := bytes.Clone(good)
	copy(swapped[bytes.LastIndex(swapped, []byte("\x8e\xad\xe8")):], "\x8e\xad\xe9")
	for want, data := range map[string][]byte{
		"not an RPM package":     []byte("hello"),
		"or it is damaged":       swapped,
		"does not have the size": good[:len(good)-1],
		"invalid package name":   build(rpmtest.Tags{1000: "../x"}),
		"invalid version":        build(rpmtest.Tags{1001: "1-0"}),
		"invalid release":        build(rpmtest.Tags{1002: ""}),
		"invalid architecture":   build(rpmtest.Tags{1022: "a/b"}),
		"the package is damaged": build(rpmtest.Tags{1116: []uint32{9}}),
	} {
		if _, err := read(data); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want one with %q", err, want)
		}
	}
	// No prefix of a package crashes the reader
	for n := range len(good) {
		if _, err := read(good[:n]); err == nil {
			t.Fatalf("accepted the first %d of %d bytes", n, len(good))
		}
	}
}

// Damaged headers with a correct size must not crash the reader either.
func FuzzRead(f *testing.F) {
	f.Add(build(nil))
	f.Add(build(rpmtest.Tags{1003: uint32(1), 5046: []string{"a"}, 5047: []string{"1:2-3"}, 5048: []uint32{12}}))
	f.Fuzz(func(_ *testing.T, data []byte) {
		if p, err := read(data); err == nil {
			_, _ = p.Fragments("00")
		}
	})
}

func TestPath(t *testing.T) {
	for path, v := range map[string][2]string{
		"Packages/0/hello-1.0-1.el9.x86_64.rpm":    {"hello", "1.0-1.el9.x86_64"},
		"Packages/4/lib-a-b+c-1~r^g-2.noarch.rpm":  {"lib-a-b+c", "4:1~r^g-2.noarch"},
		"Packages/0/python3.11-x_y-1.0-1.i686.rpm": {"python3.11-x_y", "1.0-1.i686"},
		"Packages/12/hello-1.0-1.el9.x86_64.rpm":   {"hello", "12:1.0-1.el9.x86_64"},
	} {
		if got := Path(v[0], v[1]); got != path {
			t.Errorf("Path(%v) = %s, want %s", v, got, path)
		}
		if name, version, ok := ParsePath(path); !ok || name != v[0] || version != v[1] {
			t.Errorf("ParsePath(%s) = %s, %s, %t", path, name, version, ok)
		}
	}
	for _, bad := range []string{"Packages/hello-1.0-1.x86_64.rpm", "Packages/0/hello.rpm", "Packages/0/hello-1.rpm", "Packages/0/-1-1.a.rpm", "Packages/0/hello-1.0-1.x86_64", "pool/0/hello-1.0-1.x86_64.rpm", ""} {
		if _, _, ok := ParsePath(bad); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestIndex(t *testing.T) {
	p, err := read(rpmtest.Build("tool", "1.0", "2", "noarch", map[string]string{"/usr/bin/tool": "x", "/etc/tool & co": "", "/usr/share/tool/x": ""}, "zstd", rpmtest.Tags{
		1004: "A <tool>\xff", 1005: "a\nb",
		1049: []string{"/bin/sh", "rpmlib(X)", "base", "base"}, 1048: []uint32{1 << 9, 8, 12, 12}, 1050: []string{"", "1", "2:3-4", "2:3-4"},
		1080: []uint32{20, 10}, 1081: []string{"new", "old"}, 1082: []string{"b", "a"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	f, err := p.Fragments("abc")
	if err != nil {
		t.Fatal(err)
	}
	x, err := Build([]Fragments{f}, 7)
	if err != nil {
		t.Fatal(err)
	}
	repomd, _ := x.Get("repodata/repomd.xml")
	var md struct {
		Revision int `xml:"revision"`
		Data     []struct {
			Type     string `xml:"type,attr"`
			OpenSize int    `xml:"open-size"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	if err := xml.Unmarshal(repomd, &md); err != nil || md.Revision != 7 || len(md.Data) != 3 {
		t.Fatalf("%v %+v\n%s", err, md, repomd)
	}
	lists := map[string]string{}
	for _, d := range md.Data {
		data, ok := x.Get(d.Location.Href)
		if !ok {
			t.Fatalf("no %s", d.Location.Href)
		}
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(gz)
		if err != nil || len(plain) != d.OpenSize {
			t.Errorf("%s: %d bytes, want %d, %v", d.Type, len(plain), d.OpenSize, err)
		}
		if err := xml.Unmarshal(plain, new(struct{})); err != nil {
			t.Errorf("%s: %v", d.Type, err)
		}
		lists[d.Type] = string(plain)
	}
	for list, wants := range map[string][]string{
		"primary": {
			`packages="1">`, "<summary>A &lt;tool&gt;\uFFFD</summary>", `<checksum type="sha256" pkgid="YES">abc</checksum>`,
			`<location href="Packages/0/tool-1.0-2.noarch.rpm"/>`, `<version epoch="0" ver="1.0" rel="2"/>`,
			"<rpm:requires>\n      <rpm:entry name=\"/bin/sh\" pre=\"1\"/>\n      <rpm:entry name=\"base\" flags=\"GE\" epoch=\"2\" ver=\"3\" rel=\"4\"/>\n    </rpm:requires>",
			"<file>/etc/tool &amp; co</file>\n    <file>/usr/bin/tool</file>\n  </format>",
		},
		"filelists": {`<package pkgid="abc" name="tool" arch="noarch">`, "<file>/usr/share/tool/x</file>"},
		"other":     {"<changelog author=\"old\" date=\"10\">a</changelog>\n  <changelog author=\"new\" date=\"20\">b</changelog>"},
	} {
		for _, want := range wants {
			if !strings.Contains(lists[list], want) {
				t.Errorf("%s has no %s:\n%s", list, want, lists[list])
			}
		}
	}
}
