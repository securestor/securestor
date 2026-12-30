package tfmodule

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func pack(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		h.Mode = 0o644
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Fatal("close failed")
	}
	return buf.Bytes()
}

func TestCheck(t *testing.T) {
	main := tar.Header{Name: "./main.tf"}
	for name, c := range map[string]struct {
		files []tar.Header
		want  string
	}{
		"good":         {[]tar.Header{{Name: "modules/", Typeflag: tar.TypeDir}, main, {Name: "a..b/x"}}, ""},
		"opentofu":     {[]tar.Header{{Name: "main.tofu"}}, ""},
		"json":         {[]tar.Header{{Name: "main.tf.json"}}, ""},
		"in a folder":  {[]tar.Header{{Name: "vpc/main.tf"}}, `such as "vpc"`},
		"nothing":      {[]tar.Header{{Name: "README.md"}, {Name: ".tf"}}, "no .tf file"},
		"parent":       {[]tar.Header{main, {Name: "a/../../x"}}, "invalid file name"},
		"absolute":     {[]tar.Header{main, {Name: "/etc/x"}}, "invalid file name"},
		"backslash":    {[]tar.Header{main, {Name: `..\x`}}, "invalid file name"},
		"symlink":      {[]tar.Header{main, {Name: "l", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}}, "link or special"},
		"hard link":    {[]tar.Header{main, {Name: "l", Linkname: "main.tf", Typeflag: tar.TypeLink}}, "link or special"},
		"state":        {[]tar.Header{main, {Name: "x/terraform.tfstate"}}, "state file"},
		"state backup": {[]tar.Header{main, {Name: "terraform.tfstate.backup"}}, "state file"},
		"cache":        {[]tar.Header{main, {Name: "x/.terraform/modules/a.tf"}}, ".terraform"},
	} {
		err := Check(bytes.NewReader(pack(t, c.files...)))
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	whole := pack(t, main)
	for name, data := range map[string][]byte{"no archive": []byte("hello"), "empty": nil, "cut off": whole[:len(whole)/2]} {
		if Check(bytes.NewReader(data)) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	many := make([]tar.Header, maxFiles+1)
	for i := range many {
		many[i].Name = "main.tf"
	}
	if err := Check(bytes.NewReader(pack(t, many...))); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("too many files: %v", err)
	}
}

func TestNames(t *testing.T) {
	for id, want := range map[[2]string]bool{
		{"vpc/aws", "1.0.0"}: true, {"my_vpc-2/azurerm", "1.0.0-beta.1"}: true, {"vpc/aws", "1.0"}: false,
		{"vpc/aws", "v1.0.0"}: false, {"vpc/aws", "1.0.0+a"}: false, {"vpc/aws", "01.0.0"}: false, {"vpc", "1.0.0"}: false,
		{"vpc/AWS", "1.0.0"}: false, {"vpc/aws/x", "1.0.0"}: false, {"-a/aws", "1.0.0"}: false, {"../aws", "1.0.0"}: false,
	} {
		if err := CheckID(id[0], id[1]); (err == nil) != want {
			t.Errorf("CheckID(%q) = %v", id, err)
		}
	}
	if ValidNamespace("my.repo") || !ValidNamespace("my-repo") {
		t.Error("ValidNamespace")
	}
}
