package remoteupstream

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		format, url string
		ok          bool
	}{
		{"pypi", "https://pypi.org", true},
		{"pypi", "https://pypi.org/simple/", true},
		{"PyPI", "https://pypi.org", true},
		{"npm", "https://registry.npmjs.org/", true},
		{"maven", "https://repo.maven.apache.org/maven2", true},
		{"docker", "https://registry-1.docker.io", true},
		{"nuget", "https://api.nuget.org/v3/index.json", true},
		{"nuget", "https://pkgs.dev.azure.com/org/_packaging/feed/nuget/v3/index.json", false},
		{"conan", "https://center2.conan.io", true},
		{"conan", "https://center.conan.io", false}, // for Conan 1, and no longer updated
		{"model", "https://huggingface.co", true},
		{"dataset", "https://huggingface.co/datasets", true},
		{"terraform", "https://registry.opentofu.org", true},
		{"terraform", "https://app.terraform.io", false},
		{"go", "https://proxy.golang.org", true},
		{"go", "https://goproxy.io", false},
		{"cargo", "https://index.crates.io", true},
		{"cargo", "https://crates.io", true},
		{"pypi", "http://pypi.org", false},
		{"pypi", "https://nexus.example.com/repository/pypi", false},
		{"npm", "https://registry.npmjs.org.evil.com", false},
		{"helm", "https://charts.helm.sh/stable", false},
		{"generic", "https://example.com", false},
		{"pypi", "not a url", false},
	} {
		if err := Check(tc.format, tc.url); (err == nil) != tc.ok {
			t.Errorf("%s %s: %v", tc.format, tc.url, err)
		}
	}
	if err := Check("helm", "https://x"); err == nil || !strings.Contains(err.Error(), "cargo, conan, dataset, docker, go, maven, model, npm, nuget, pypi, terraform") {
		t.Errorf("unsupported format message: %v", err)
	}
	for _, f := range Formats() {
		if err := Check(f, Suggested(f)); err != nil {
			t.Errorf("suggested URL for %s refused: %v", f, err)
		}
	}
}
