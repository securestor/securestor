package depversions

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// ErrNotFound means the registry does not know the package (a private or
// renamed package): its latest version is unknown, which is not an error.
var ErrNotFound = errors.New("package not found in registry")

// Registries are the base URLs looked up, one per purl type. Point them at an
// internal mirror (Artifactory, Nexus, SecureStor's own proxy) to keep
// lookups inside the network.
type Registries struct {
	NPM, PyPI, Maven, Go, Cargo, NuGet, RubyGems string
}

// DefaultRegistries are the public registries.
func DefaultRegistries() Registries {
	return Registries{
		NPM:      "https://registry.npmjs.org",
		PyPI:     "https://pypi.org",
		Maven:    "https://repo1.maven.org/maven2",
		Go:       "https://proxy.golang.org",
		Cargo:    "https://crates.io",
		NuGet:    "https://api.nuget.org",
		RubyGems: "https://rubygems.org",
	}
}

// ecosystems maps purl types to the lookup for them.
var ecosystems = map[string]func(*Checker, context.Context, Package) (string, error){
	"npm":    (*Checker).latestNPM,
	"pypi":   (*Checker).latestPyPI,
	"maven":  (*Checker).latestMaven,
	"golang": (*Checker).latestGo,
	"cargo":  (*Checker).latestCargo,
	"nuget":  (*Checker).latestNuGet,
	"gem":    (*Checker).latestGem,
}

// Supported reports whether latest versions can be looked up for a purl type.
func Supported(ecosystem string) bool {
	_, ok := ecosystems[ecosystem]
	return ok
}

// maxRegistryBody caps a registry response (PyPI's JSON lists every release).
const maxRegistryBody = 16 << 20

func (c *Checker) getJSON(ctx context.Context, u string, out any) error {
	body, err := c.get(ctx, u, "application/json")
	if err != nil {
		return err
	}
	defer body.Close()
	if err := json.NewDecoder(io.LimitReader(body, maxRegistryBody)).Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", redact(u), err)
	}
	return nil
}

func (c *Checker) get(ctx context.Context, u, accept string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	// crates.io refuses requests without a descriptive User-Agent.
	req.Header.Set("User-Agent", "securestor-dependency-scan (+https://github.com/securestor/securestor)")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		resp.Body.Close()
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", redact(u), resp.StatusCode)
	}
	return resp.Body, nil
}

// redact drops credentials and query strings from a URL for errors and logs.
func redact(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "registry"
	}
	p.User, p.RawQuery = nil, ""
	return p.String()
}

func (c *Checker) latestNPM(ctx context.Context, p Package) (string, error) {
	name := p.Name
	if p.Namespace != "" {
		name = p.Namespace + "/" + p.Name // @scope/name
	}
	var doc struct {
		Version string `json:"version"`
	}
	// The "latest" dist-tag is what `npm install` picks.
	err := c.getJSON(ctx, c.reg.NPM+"/"+url.PathEscape(name)+"/latest", &doc)
	return doc.Version, err
}

func (c *Checker) latestPyPI(ctx context.Context, p Package) (string, error) {
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
	}
	// info.version is the latest non-pre-release (yanked releases excluded).
	err := c.getJSON(ctx, c.reg.PyPI+"/pypi/"+url.PathEscape(p.Name)+"/json", &doc)
	return doc.Info.Version, err
}

func (c *Checker) latestMaven(ctx context.Context, p Package) (string, error) {
	if p.Namespace == "" {
		return "", ErrNotFound
	}
	u := c.reg.Maven + "/" + strings.ReplaceAll(escapePath(p.Namespace), ".", "/") + "/" + url.PathEscape(p.Name) + "/maven-metadata.xml"
	body, err := c.get(ctx, u, "application/xml")
	if err != nil {
		return "", err
	}
	defer body.Close()
	var doc struct {
		Versioning struct {
			Release  string   `xml:"release"`
			Versions []string `xml:"versions>version"`
		} `xml:"versioning"`
	}
	if err := xml.NewDecoder(io.LimitReader(body, maxRegistryBody)).Decode(&doc); err != nil {
		return "", fmt.Errorf("decode %s: %w", redact(u), err)
	}
	// <release> can be a milestone; prefer the highest final release listed.
	return highestStable(append(doc.Versioning.Versions, doc.Versioning.Release)), nil
}

func (c *Checker) latestGo(ctx context.Context, p Package) (string, error) {
	module := p.Name
	if p.Namespace != "" {
		module = p.Namespace + "/" + p.Name
	}
	var doc struct {
		Version string `json:"Version"`
	}
	err := c.getJSON(ctx, c.reg.Go+"/"+escapeGoModule(module)+"/@latest", &doc)
	if err == nil && strings.Count(doc.Version, "-") >= 2 && strings.HasPrefix(doc.Version, "v0.0.0-") {
		// A pseudo-version: the module has no tagged release to compare against.
		return "", ErrNotFound
	}
	return doc.Version, err
}

func (c *Checker) latestCargo(ctx context.Context, p Package) (string, error) {
	var doc struct {
		Crate struct {
			MaxStable string `json:"max_stable_version"`
		} `json:"crate"`
	}
	err := c.getJSON(ctx, c.reg.Cargo+"/api/v1/crates/"+url.PathEscape(p.Name), &doc)
	return doc.Crate.MaxStable, err
}

func (c *Checker) latestNuGet(ctx context.Context, p Package) (string, error) {
	var doc struct {
		Versions []string `json:"versions"`
	}
	err := c.getJSON(ctx, c.reg.NuGet+"/v3-flatcontainer/"+url.PathEscape(strings.ToLower(p.Name))+"/index.json", &doc)
	return highestStable(doc.Versions), err
}

func (c *Checker) latestGem(ctx context.Context, p Package) (string, error) {
	var doc struct {
		Version string `json:"version"`
	}
	err := c.getJSON(ctx, c.reg.RubyGems+"/api/v1/versions/"+url.PathEscape(p.Name)+"/latest.json", &doc)
	if err == nil && doc.Version == "unknown" {
		return "", ErrNotFound
	}
	return doc.Version, err
}

// highestStable is the highest version in vs that is not a pre-release.
func highestStable(vs []string) string {
	best := ""
	for _, v := range vs {
		if v == "" || IsPrerelease(v) {
			continue
		}
		if best == "" {
			best = v
			continue
		}
		if cmp, ok := Compare(v, best); ok && cmp > 0 {
			best = v
		}
	}
	return best
}

// escapePath escapes each segment of a slash-separated path.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

// escapeGoModule applies the module proxy's case encoding (upper-case letters
// become "!" + lower case) to each path segment.
func escapeGoModule(module string) string {
	var b strings.Builder
	for _, r := range module {
		if unicode.IsUpper(r) {
			b.WriteByte('!')
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteRune(r)
	}
	// "!" is a legal path character; keep the proxy's marker unescaped.
	return strings.ReplaceAll(escapePath(b.String()), "%21", "!")
}
