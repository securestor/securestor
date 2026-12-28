// Package crate checks Rust crates and describes them in the format of a Cargo registry index.
package crate

import (
	"archive/tar"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/semver"
)

const (
	maxMetadata = 4 << 20 // the JSON of a publish request; it repeats the readme
	maxManifest = 1 << 20
	maxUnpacked = 1 << 30
	maxEntries  = 100_000
)

// The names crates.io accepts.
var nameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// ValidName reports whether name can be the name of a crate.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Canonical is equal for names that must not exist side by side: Cargo users mix up "-" and
// "_", and the index ignores case.
func Canonical(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// ValidVersion reports whether v is a full semantic version such as 1.2.3-beta.1+build.
func ValidVersion(v string) bool {
	return !strings.HasPrefix(v, "v") && semver.IsValid("v"+v) &&
		semver.Canonical("v"+v) == "v"+WithoutBuild(v)
}

// WithoutBuild cuts the build metadata, which does not make a version another one.
func WithoutBuild(v string) string {
	v, _, _ = strings.Cut(v, "+")
	return v
}

// Compare orders versions as Cargo does.
func Compare(a, b string) int { return semver.Compare("v"+a, "v"+b) }

// IndexPath is where the index has the file of a crate, for a lower-case name.
func IndexPath(name string) string {
	switch n := len(name); {
	case n == 0:
		return ""
	case n < 3:
		return fmt.Sprintf("%d/%s", n, name)
	case n == 3:
		return "3/" + name[:1] + "/" + name
	}
	return name[:2] + "/" + name[2:4] + "/" + name
}

// Publish is the part of a publish request's JSON that SecureStor uses.
type Publish struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []PublishDep        `json:"deps"`
	Features    map[string][]string `json:"features"`
	Description string              `json:"description"`
	License     string              `json:"license"`
	Links       string              `json:"links"`
	RustVersion string              `json:"rust_version"`
}

// PublishDep is a dependency in a publish request. Registry is empty for this registry.
type PublishDep struct {
	Name            string   `json:"name"`
	VersionReq      string   `json:"version_req"`
	Features        []string `json:"features"`
	Optional        bool     `json:"optional"`
	DefaultFeatures bool     `json:"default_features"`
	Target          *string  `json:"target"`
	Kind            string   `json:"kind"`
	Registry        *string  `json:"registry"`
	ExplicitName    string   `json:"explicit_name_in_toml"`
}

// Entry is one version in the index file of a crate.
type Entry struct {
	Name        string              `json:"name"`
	Vers        string              `json:"vers"`
	Deps        []Dep               `json:"deps"`
	Cksum       string              `json:"cksum"`
	Features    map[string][]string `json:"features"`
	Yanked      bool                `json:"yanked"`
	Links       string              `json:"links,omitempty"`
	V           int                 `json:"v,omitempty"`
	Features2   map[string][]string `json:"features2,omitempty"`
	RustVersion string              `json:"rust_version,omitempty"`
}

// Dep is a dependency in the index. For a renamed one, Name is the new name and Package the
// crate's.
type Dep struct {
	Name            string   `json:"name"`
	Req             string   `json:"req"`
	Features        []string `json:"features"`
	Optional        bool     `json:"optional"`
	DefaultFeatures bool     `json:"default_features"`
	Target          *string  `json:"target"`
	Kind            string   `json:"kind"`
	Registry        *string  `json:"registry"`
	Package         string   `json:"package,omitempty"`
}

// ReadPublish reads the start of a publish request, up to the crate file, and returns the
// size of that file.
func ReadPublish(r io.Reader) (*Publish, int64, error) {
	var n uint32
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return nil, 0, errors.New("the request is not one that cargo publish sends")
	}
	if n > maxMetadata {
		return nil, 0, fmt.Errorf("the metadata is larger than %d bytes", maxMetadata)
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, 0, errors.New("the request ends too early")
	}
	var p Publish
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, 0, fmt.Errorf("invalid metadata: %w", err)
	}
	if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
		return nil, 0, errors.New("the request ends too early")
	}
	return &p, int64(n), p.check()
}

func (p *Publish) check() error {
	if !ValidName(p.Name) {
		return fmt.Errorf("invalid crate name %q: use up to 64 letters, digits, - and _, starting with a letter", p.Name)
	}
	if !ValidVersion(p.Vers) {
		return fmt.Errorf("%q is not a semantic version such as 1.2.3", p.Vers)
	}
	for i := range p.Deps {
		d := &p.Deps[i]
		if !ValidName(d.Name) || strings.TrimSpace(d.VersionReq) == "" {
			return fmt.Errorf("the dependency %q has no valid name and version", d.Name)
		}
		switch d.Kind {
		case "":
			d.Kind = "normal"
		case "normal", "build", "dev":
		default:
			return fmt.Errorf("the dependency %q has the unknown kind %q", d.Name, d.Kind)
		}
	}
	return nil
}

// Entry describes the version for the index. cksum is the SHA-256 of the crate file in hex.
func (p *Publish) Entry(cksum string) Entry {
	e := Entry{Name: p.Name, Vers: p.Vers, Deps: []Dep{}, Cksum: cksum, Features: map[string][]string{},
		Links: p.Links, RustVersion: p.RustVersion}
	for _, d := range p.Deps {
		dep := Dep{Name: d.Name, Req: d.VersionReq, Features: d.Features, Optional: d.Optional,
			DefaultFeatures: d.DefaultFeatures, Target: d.Target, Kind: d.Kind, Registry: d.Registry}
		if dep.Features == nil {
			dep.Features = []string{}
		}
		if d.ExplicitName != "" {
			dep.Name, dep.Package = d.ExplicitName, d.Name
		}
		e.Deps = append(e.Deps, dep)
	}
	for name, values := range p.Features {
		if values == nil {
			values = []string{}
		}
		// Old versions of Cargo stop at this syntax: it has a field of its own that they skip
		if newSyntax(values) {
			if e.Features2 == nil {
				e.Features2 = map[string][]string{}
			}
			e.Features2[name], e.V = values, 2
			continue
		}
		e.Features[name] = values
	}
	return e
}

func newSyntax(values []string) bool {
	for _, v := range values {
		if strings.HasPrefix(v, "dep:") || strings.Contains(v, "?/") {
			return true
		}
	}
	return false
}

// Manifest is the part of a crate's Cargo.toml that is compared and scanned.
type Manifest struct {
	Package struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
	} `toml:"package"`
	Dependencies map[string]any `toml:"dependencies"`
	Target       map[string]struct {
		Dependencies map[string]any `toml:"dependencies"`
	} `toml:"target"`
}

// ParseManifest reads the Cargo.toml of a published crate.
func ParseManifest(r io.Reader) (*Manifest, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxManifest+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxManifest {
		return nil, fmt.Errorf("Cargo.toml is larger than %d bytes", maxManifest)
	}
	var m Manifest
	if err := toml.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("invalid Cargo.toml: %w", err)
	}
	return &m, nil
}

// Check requires r to be the .crate file of name and version: a gzipped tar with everything
// in one folder, no links, and a Cargo.toml that says the same.
func Check(r io.Reader, name, version string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return errors.New("the crate is not a gzipped tarball")
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxUnpacked}
	tr := tar.NewReader(limited)
	top := name + "-" + version
	found := false
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if limited.N <= 0 || n >= maxEntries {
			return errors.New("the crate unpacks to too much data")
		}
		if err != nil {
			return errors.New("the crate is not a gzipped tarball")
		}
		clean := path.Clean(h.Name)
		if clean != strings.TrimSuffix(h.Name, "/") || clean != top && !strings.HasPrefix(clean, top+"/") {
			return fmt.Errorf("the file %q is not in the folder %q", h.Name, top)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return fmt.Errorf("%q is not a regular file", h.Name)
		}
		if clean != top+"/Cargo.toml" {
			continue
		}
		if found {
			return errors.New("the crate has more than one Cargo.toml")
		}
		m, err := ParseManifest(tr)
		if err != nil {
			return err
		}
		if m.Package.Name != name || m.Package.Version != version {
			return fmt.Errorf("Cargo.toml is for %s %s, not %s %s", m.Package.Name, m.Package.Version, name, version)
		}
		found = true
	}
	if !found {
		return errors.New("the crate has no Cargo.toml")
	}
	return nil
}
