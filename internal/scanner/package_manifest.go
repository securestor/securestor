package scanner

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/textproto"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/securestor/securestor/internal/conan"
	"github.com/securestor/securestor/internal/crate"
)

// Syft reads lock files and installed packages. A published npm tarball, wheel or sdist is
// neither, so Syft lists nothing in it and a vulnerable release would scan as clean. These
// functions read the package's own manifest instead: the package itself, and the dependencies
// it pins to one exact version. A dependency given as a range is left out, because npm and pip
// install the newest version the range allows, which the manifest does not say.

// packageComponent is one package version for vulnerability matching.
type packageComponent struct {
	Name, Version, PURL string
	CPE                 string // for databases that do not know the PURL
}

const (
	manifestMaxBytes   = 8 << 20
	manifestMaxEntries = 100_000
	manifestMaxRead    = 4 << 30 // decompressed bytes walked to find the manifest
)

var (
	npmExactRe    = regexp.MustCompile(`^[v=\s]*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?$`)
	pypiPinRe     = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?\s*={2,3}\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)\s*\)?\s*$`)
	pypiNameSepRe = regexp.MustCompile(`[-_.]+`)
)

// manifestComponents returns what the package file at p declares, or nil when it is not an npm
// tarball, wheel, sdist or crate.
func manifestComponents(ctx context.Context, p string) []packageComponent {
	head, err := readHead(p, 4)
	if err != nil || len(head) < 4 {
		return nil
	}
	var comps []packageComponent
	switch {
	case string(head) == "PK\x03\x04":
		comps = wheelComponents(p)
	case head[0] == 0x1f && head[1] == 0x8b:
		comps = tarballComponents(ctx, p)
	}
	seen := map[string]bool{}
	out := comps[:0]
	for _, c := range comps {
		if c.Name == "" || c.Version == "" || seen[c.PURL] {
			continue
		}
		seen[c.PURL] = true
		out = append(out, c)
	}
	return out
}

func wheelComponents(p string) []packageComponent {
	zr, err := zip.OpenReader(p)
	if err != nil {
		return nil
	}
	defer zr.Close()
	for _, f := range zr.File {
		dir, base, ok := strings.Cut(f.Name, "/")
		if !ok || base != "METADATA" || !strings.HasSuffix(dir, ".dist-info") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close()
		return pythonComponents(rc)
	}
	return nil
}

// tarballComponents reads package.json (npm), PKG-INFO (sdist) or else Cargo.toml (crate) from the archive's top folder.
func tarballComponents(ctx context.Context, p string) []packageComponent {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	gz, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return nil
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, manifestMaxRead))
	var crateComps []packageComponent // npm packages and sdists can have a Cargo.toml too
	for i := 0; i < manifestMaxEntries && ctx.Err() == nil; i++ {
		h, err := tr.Next()
		if err != nil {
			return crateComps
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(h.Name, "./"), "/")
		if len(parts) != 2 {
			continue
		}
		switch parts[1] {
		case "package.json":
			return npmComponents(tr)
		case "PKG-INFO":
			return pythonComponents(tr)
		case "Cargo.toml":
			crateComps = cargoComponents(tr)
		}
	}
	return crateComps
}

// cargoComponents reads a published Cargo.toml: the crate, and dependencies on one exact
// version ("=1.2.3").
func cargoComponents(r io.Reader) []packageComponent {
	m, err := crate.ParseManifest(r)
	if err != nil {
		return nil
	}
	var comps []packageComponent
	add := func(name, version string) {
		if crate.ValidName(name) && crate.ValidVersion(version) {
			comps = append(comps, packageComponent{Name: name, Version: version, PURL: "pkg:cargo/" + name + "@" + strings.ReplaceAll(version, "+", "%2B")})
		}
	}
	add(m.Package.Name, m.Package.Version)
	addAll := func(deps map[string]any) {
		for name, spec := range deps {
			req, _ := spec.(string)
			if t, ok := spec.(map[string]any); ok {
				req, _ = t["version"].(string)
				if p, ok := t["package"].(string); ok { // renamed
					name = p
				}
			}
			if v, ok := strings.CutPrefix(strings.TrimSpace(req), "="); ok {
				add(name, strings.TrimSpace(v))
			}
		}
	}
	addAll(m.Dependencies)
	for _, t := range m.Target {
		addAll(t.Dependencies)
	}
	return comps
}

// conanComponents lists the library in a stored Conan revision, and those built into it, once for
// each other name that vulnerability databases use.
func conanComponents(p string) ([]packageComponent, error) {
	refs, err := conan.ReadLock(p)
	if err != nil {
		return nil, err
	}
	var comps []packageComponent
	for _, r := range refs {
		for _, cpe := range r.CPEs() {
			comps = append(comps, packageComponent{Name: r.Name, Version: r.Version, PURL: r.PURL(), CPE: cpe})
		}
	}
	return comps, nil
}

func npmPURL(name, version string) string {
	return "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
}

func npmComponents(r io.Reader) []packageComponent {
	// Each field is decoded on its own: one of an unexpected type must not hide the others.
	var doc map[string]json.RawMessage
	if json.NewDecoder(io.LimitReader(r, manifestMaxBytes)).Decode(&doc) != nil {
		return nil
	}
	var name, version string
	_ = json.Unmarshal(doc["name"], &name)
	_ = json.Unmarshal(doc["version"], &version)
	var comps []packageComponent
	add := func(name, spec string) {
		// "alias": "npm:real-name@1.2.3"
		if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
			at := strings.LastIndex(rest, "@")
			if at <= 0 {
				return
			}
			name, spec = rest[:at], rest[at+1:]
		}
		if m := npmExactRe.FindStringSubmatch(spec); m != nil && name != "" {
			comps = append(comps, packageComponent{Name: name, Version: m[1], PURL: npmPURL(name, m[1])})
		}
	}
	add(name, version)
	for _, field := range []string{"dependencies", "optionalDependencies"} {
		var deps map[string]json.RawMessage
		_ = json.Unmarshal(doc[field], &deps)
		names := make([]string, 0, len(deps))
		for n := range deps {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			var spec string
			if json.Unmarshal(deps[n], &spec) == nil {
				add(n, spec)
			}
		}
	}
	return comps
}

func pythonComponents(r io.Reader) []packageComponent {
	// Core metadata is a header block; the description that may follow it is not read. A
	// malformed line ends the block early, with the headers before it kept.
	hdr, _ := textproto.NewReader(bufio.NewReader(io.LimitReader(r, manifestMaxBytes))).ReadMIMEHeader()
	var comps []packageComponent
	add := func(name, version string) {
		n := strings.ToLower(pypiNameSepRe.ReplaceAllString(strings.TrimSpace(name), "-"))
		v := strings.TrimSpace(version)
		if n != "" && v != "" {
			comps = append(comps, packageComponent{Name: n, Version: v, PURL: "pkg:pypi/" + n + "@" + strings.ReplaceAll(v, "+", "%2B")})
		}
	}
	add(hdr.Get("Name"), hdr.Get("Version"))
	for _, req := range hdr.Values("Requires-Dist") {
		spec, marker, _ := strings.Cut(req, ";")
		if strings.Contains(marker, "extra") {
			continue // installed only on request
		}
		if m := pypiPinRe.FindStringSubmatch(spec); m != nil {
			add(m[1], m[2])
		}
	}
	return comps
}

// componentSBOM is a CycloneDX document of the components, for Grype.
func componentSBOM(comps []packageComponent) []byte {
	type component struct {
		Type    string `json:"type"`
		BOMRef  string `json:"bom-ref"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
		CPE     string `json:"cpe,omitempty"`
	}
	list := make([]component, 0, len(comps))
	for _, c := range comps {
		list = append(list, component{"library", c.PURL + c.CPE, c.Name, c.Version, c.PURL, c.CPE})
	}
	out, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": list})
	return out
}

// mergeFindings appends the findings of more that found does not have yet.
func mergeFindings(found, more []Vulnerability) []Vulnerability {
	key := func(v Vulnerability) string {
		return v.ID + "\x00" + strings.ToLower(v.Package) + "\x00" + v.Version
	}
	seen := make(map[string]bool, len(found))
	for _, v := range found {
		seen[key(v)] = true
	}
	for _, v := range more {
		if !seen[key(v)] {
			seen[key(v)] = true
			found = append(found, v)
		}
	}
	return found
}
