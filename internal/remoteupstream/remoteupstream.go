// Package remoteupstream says which remote sources a remote repository can
// read from. SecureStor's proxy (internal/handlers/remote_proxy_handler.go)
// fetches from a fixed public registry per format, with its cache, integrity
// checks and download gate; a remote repository of that format reads through
// it. Other upstreams, and formats the proxy does not serve, are refused when
// the repository is created, so a remote repository never claims to fetch
// what it cannot.
package remoteupstream

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

type upstream struct {
	suggested string   // what to enter as the remote URL
	hosts     []string // hosts accepted for it
}

// The hosts must stay in step with defaultProxyUpstreams in the proxy.
var byFormat = map[string]upstream{
	"pypi":   {"https://pypi.org", []string{"pypi.org", "files.pythonhosted.org"}},
	"npm":    {"https://registry.npmjs.org", []string{"registry.npmjs.org"}},
	"maven":  {"https://repo1.maven.org/maven2", []string{"repo1.maven.org", "repo.maven.apache.org"}},
	"docker": {"https://registry-1.docker.io", []string{"registry-1.docker.io", "docker.io", "index.docker.io", "hub.docker.com"}},
	"nuget":  {"https://api.nuget.org/v3/index.json", []string{"api.nuget.org", "www.nuget.org", "nuget.org"}},
	"conan":  {"https://center2.conan.io", []string{"center2.conan.io"}},
	"go":     {"https://proxy.golang.org", []string{"proxy.golang.org"}},
	"cargo":  {"https://index.crates.io", []string{"index.crates.io", "crates.io"}},
	// Hugging Face
	"model":   {"https://huggingface.co", []string{"huggingface.co"}},
	"dataset": {"https://huggingface.co", []string{"huggingface.co"}},
	// The proxy reads from the registry whose URL the repository has
	"terraform": {"https://registry.terraform.io", []string{"registry.terraform.io", "registry.opentofu.org"}},
}

// Formats lists the formats a remote repository can proxy.
func Formats() []string {
	out := make([]string, 0, len(byFormat))
	for f := range byFormat {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Supported reports whether remote repositories of the format can fetch.
func Supported(format string) bool {
	_, ok := byFormat[strings.ToLower(format)]
	return ok
}

// Suggested is the remote URL to use for the format, or "".
func Suggested(format string) string {
	return byFormat[strings.ToLower(format)].suggested
}

// Check reports whether a remote repository of the format can read from
// rawURL.
func Check(format, rawURL string) error {
	up, ok := byFormat[strings.ToLower(format)]
	if !ok {
		return fmt.Errorf("remote %s repositories are not supported: SecureStor proxies %s only", format, strings.Join(Formats(), ", "))
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return fmt.Errorf("remote URL %q is not a URL", rawURL)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("remote URL must use https")
	}
	if u.User != nil {
		return fmt.Errorf("remote URL must not contain a user name or password")
	}
	if p := u.Port(); p != "" && p != "443" {
		return fmt.Errorf("remote URL must use the standard https port")
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range up.hosts {
		if host == h {
			return nil
		}
	}
	return fmt.Errorf("remote %s repositories read from %s; other upstreams (such as a private mirror) are not supported yet", format, up.suggested)
}
