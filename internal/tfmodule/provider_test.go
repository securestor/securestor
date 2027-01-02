package tfmodule

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files ...zip.FileHeader) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		if _, err := zw.CreateHeader(&f); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCheckProvider(t *testing.T) {
	program := zip.FileHeader{Name: "terraform-provider-acme_v1.0.0_x5"}
	good := zipOf(t, zip.FileHeader{Name: "LICENSE"}, program, zip.FileHeader{Name: "docs/index.md"})
	check := func(b []byte) error { return CheckProvider(bytes.NewReader(b), int64(len(b)), "acme") }
	if err := check(good); err != nil {
		t.Fatal(err)
	}
	link := zip.FileHeader{Name: "terraform-provider-acme"}
	link.SetMode(fs.ModeSymlink | 0o777)
	for name, c := range map[string]struct {
		body []byte
		want string
	}{
		"text":           {[]byte("text"), "not a .zip"},
		"data in front":  {append([]byte("#!/bin/sh\n"), good...), "not a .zip"},
		"no program":     {zipOf(t, zip.FileHeader{Name: "main.tf"}), "must be at the top"},
		"in a folder":    {zipOf(t, zip.FileHeader{Name: "dist/terraform-provider-acme"}), "must be at the top"},
		"other provider": {zipOf(t, zip.FileHeader{Name: "terraform-provider-other"}), "must be at the top"},
		"up":             {zipOf(t, program, zip.FileHeader{Name: "../x"}), "not allowed"},
		"absolute":       {zipOf(t, program, zip.FileHeader{Name: "/etc/x"}), "not allowed"},
		"backslash":      {zipOf(t, program, zip.FileHeader{Name: `..\x`}), "not allowed"},
		"link":           {zipOf(t, link), "links are not allowed"},
	} {
		if err := check(c.body); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProviderNames(t *testing.T) {
	kind, version, platform, err := ParseProviderFile("terraform-provider-my-acme_1.2.0-rc.1_linux_arm64.zip")
	if err != nil || kind != "my-acme" || version != "1.2.0-rc.1" || platform != "linux_arm64" || ProviderFile(kind, version, platform) != "terraform-provider-my-acme_1.2.0-rc.1_linux_arm64.zip" {
		t.Errorf("%q %q %q %v", kind, version, platform, err)
	}
	for _, f := range []string{"", "acme_1.0.0_linux_amd64.zip", "terraform-provider-acme_1.0.0_linux.zip", "terraform-provider-acme_v1.0.0_linux_amd64.zip",
		"terraform-provider-Acme_1.0.0_linux_amd64.zip", "terraform-provider-a--b_1.0.0_linux_amd64.zip", "terraform-provider-acme_1.0_linux_amd64.zip",
		"terraform-provider-acme_1.0.0_linux_amd64_v1.zip", "terraform-provider-acme_1.0.0_linux_amd64.tar.gz", "terraform-provider-a/b_1.0.0_linux_amd64.zip"} {
		if _, _, _, err := ParseProviderFile(f); err == nil {
			t.Errorf("%q accepted", f)
		}
	}
	if kind, version, ok := ParseProviderSums(ProviderSums("acme", "1.0.0")); !ok || kind != "acme" || version != "1.0.0" {
		t.Errorf("sums: %q %q %v", kind, version, ok)
	}
	// A name is either a module or a provider
	for name, provider := range map[string]bool{"acme/linux_amd64": true, "vpc/aws": false, "acme/linux_amd64/x": false, "acme": false} {
		if _, _, ok := SplitProvider(name); ok != provider || ok && ValidName(name) {
			t.Errorf("%q: provider %v, module %v", name, ok, ValidName(name))
		}
	}
}
