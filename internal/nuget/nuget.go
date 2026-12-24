// Package nuget reads NuGet packages (.nupkg): the package manifest
// (.nuspec), NuGet's version normalization and the parts of a package that
// run code on a developer's machine or build server. The native registry
// (internal/registry) and the NuGet scanner (internal/scanner) both use it.
package nuget

import (
	"archive/zip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Limits for reading untrusted packages.
const (
	// MaxEntries bounds the files in one package.
	MaxEntries = 50000
	// MaxNuspecBytes bounds the manifest.
	MaxNuspecBytes = 1 << 20
	// maxIDLength is nuget.org's limit for a package ID.
	maxIDLength = 100
)

var (
	idRe = regexp.MustCompile(`^\w+([.-]\w+)*$`)
	// versionRe accepts SemVer 2.0 and NuGet's legacy four-part versions.
	versionRe = regexp.MustCompile(`^(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

// ValidID reports whether id is an acceptable package ID.
func ValidID(id string) bool {
	return len(id) > 0 && len(id) <= maxIDLength && idRe.MatchString(id)
}

// NormalizeVersion returns the normalized form NuGet uses in URLs and for
// equality: no leading zeros, a fourth part only when it is not zero, and no
// build metadata. It fails for strings that are not NuGet versions.
func NormalizeVersion(v string) (string, error) {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return "", fmt.Errorf("%q is not a valid NuGet version", v)
	}
	part := func(s string) (string, error) {
		if s == "" {
			return "0", nil
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return "", fmt.Errorf("%q is not a valid NuGet version", v)
		}
		return strconv.FormatUint(n, 10), nil
	}
	parts := make([]string, 4)
	for i := 0; i < 4; i++ {
		p, err := part(m[i+1])
		if err != nil {
			return "", err
		}
		parts[i] = p
	}
	out := parts[0] + "." + parts[1] + "." + parts[2]
	if parts[3] != "0" {
		out += "." + parts[3]
	}
	return out + m[5], nil
}

// IsSemVer2 reports whether the version needs a SemVer 2.0 client: a
// dotted pre-release label or build metadata.
func IsSemVer2(v string) bool {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(v))
	return m != nil && (strings.Contains(m[5], ".") || m[6] != "")
}

// IsPrerelease reports whether the version has a pre-release label.
func IsPrerelease(v string) bool {
	m := versionRe.FindStringSubmatch(strings.TrimSpace(v))
	return m != nil && m[5] != ""
}

// CompareVersions orders two NuGet versions (SemVer 2.0 precedence; the
// legacy fourth part counts before the pre-release label). Unparsable
// versions sort first.
func CompareVersions(a, b string) int {
	ma, mb := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	switch {
	case ma == nil && mb == nil:
		return strings.Compare(a, b)
	case ma == nil:
		return -1
	case mb == nil:
		return 1
	}
	for i := 1; i <= 4; i++ {
		x, _ := strconv.ParseUint(orZero(ma[i]), 10, 64)
		y, _ := strconv.ParseUint(orZero(mb[i]), 10, 64)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	pa, pb := strings.TrimPrefix(ma[5], "-"), strings.TrimPrefix(mb[5], "-")
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1 // a release sorts after its pre-releases
	case pb == "":
		return -1
	}
	fa, fb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(fa) && i < len(fb); i++ {
		if c := comparePrereleaseField(fa[i], fb[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(fa) < len(fb):
		return -1
	case len(fa) > len(fb):
		return 1
	}
	return 0
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

func comparePrereleaseField(a, b string) int {
	na, errA := strconv.ParseUint(a, 10, 64)
	nb, errB := strconv.ParseUint(b, 10, 64)
	switch {
	case errA == nil && errB == nil:
		switch {
		case na < nb:
			return -1
		case na > nb:
			return 1
		}
		return 0
	case errA == nil:
		return -1 // numeric labels sort before alphanumeric ones
	case errB == nil:
		return 1
	}
	// NuGet compares labels case-insensitively
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

// Dependency is one declared dependency.
type Dependency struct {
	ID              string `json:"id"`
	Range           string `json:"range,omitempty"`
	TargetFramework string `json:"target_framework,omitempty"`
}

// MinVersion returns the lowest version the dependency's range allows, which
// is the version NuGet restore picks when nothing else constrains it. It is
// "" for an open lower bound ("(,2.0]") or an unparsable range.
func (d Dependency) MinVersion() string {
	r := strings.TrimSpace(d.Range)
	if r == "" {
		return ""
	}
	exclusive := strings.HasPrefix(r, "(")
	r = strings.TrimLeft(r, "[(")
	r = strings.TrimRight(r, "])")
	lower := strings.TrimSpace(strings.SplitN(r, ",", 2)[0])
	if lower == "" || exclusive {
		// An exclusive lower bound has no single "lowest" version
		return ""
	}
	v, err := NormalizeVersion(lower)
	if err != nil {
		return ""
	}
	return v
}

// Manifest is the subset of a .nuspec SecureStor serves and checks.
type Manifest struct {
	ID                       string       `json:"id"`
	Version                  string       `json:"version"` // as written in the nuspec
	Title                    string       `json:"title,omitempty"`
	Authors                  string       `json:"authors,omitempty"`
	Owners                   string       `json:"owners,omitempty"`
	Description              string       `json:"description,omitempty"`
	Summary                  string       `json:"summary,omitempty"`
	ReleaseNotes             string       `json:"release_notes,omitempty"`
	Tags                     string       `json:"tags,omitempty"`
	ProjectURL               string       `json:"project_url,omitempty"`
	IconURL                  string       `json:"icon_url,omitempty"`
	LicenseURL               string       `json:"license_url,omitempty"`
	LicenseExpression        string       `json:"license_expression,omitempty"`
	LicenseFile              string       `json:"license_file,omitempty"`
	RepositoryURL            string       `json:"repository_url,omitempty"`
	RepositoryCommit         string       `json:"repository_commit,omitempty"`
	RequireLicenseAcceptance bool         `json:"require_license_acceptance,omitempty"`
	DevelopmentDependency    bool         `json:"development_dependency,omitempty"`
	MinClientVersion         string       `json:"min_client_version,omitempty"`
	PackageTypes             []string     `json:"package_types,omitempty"`
	Dependencies             []Dependency `json:"dependencies,omitempty"`
	// Frameworks lists the target frameworks that have dependency groups.
	Frameworks []string `json:"frameworks,omitempty"`
}

// The nuspec schema namespace changes between versions; matching on local
// names only (xml:"metadata>id") accepts every one of them.
type nuspecXML struct {
	Metadata struct {
		ID                       string `xml:"id"`
		Version                  string `xml:"version"`
		Title                    string `xml:"title"`
		Authors                  string `xml:"authors"`
		Owners                   string `xml:"owners"`
		Description              string `xml:"description"`
		Summary                  string `xml:"summary"`
		ReleaseNotes             string `xml:"releaseNotes"`
		Tags                     string `xml:"tags"`
		ProjectURL               string `xml:"projectUrl"`
		IconURL                  string `xml:"iconUrl"`
		LicenseURL               string `xml:"licenseUrl"`
		RequireLicenseAcceptance bool   `xml:"requireLicenseAcceptance"`
		DevelopmentDependency    bool   `xml:"developmentDependency"`
		MinClientVersion         string `xml:"minClientVersion,attr"`
		License                  struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"license"`
		Repository struct {
			URL    string `xml:"url,attr"`
			Commit string `xml:"commit,attr"`
		} `xml:"repository"`
		PackageTypes struct {
			Types []struct {
				Name string `xml:"name,attr"`
			} `xml:"packageType"`
		} `xml:"packageTypes"`
		Dependencies struct {
			// Old style: dependencies directly under <dependencies>
			Flat []struct {
				ID      string `xml:"id,attr"`
				Version string `xml:"version,attr"`
			} `xml:"dependency"`
			Groups []struct {
				TargetFramework string `xml:"targetFramework,attr"`
				Deps            []struct {
					ID      string `xml:"id,attr"`
					Version string `xml:"version,attr"`
				} `xml:"dependency"`
			} `xml:"group"`
		} `xml:"dependencies"`
	} `xml:"metadata"`
}

// ParseNuspec reads a .nuspec document.
func ParseNuspec(r io.Reader) (*Manifest, error) {
	dec := xml.NewDecoder(io.LimitReader(r, MaxNuspecBytes))
	dec.Strict = true
	// No entity expansion beyond the XML built-ins; DOCTYPE declarations are refused below.
	var doc nuspecXML
	if err := decodeNoDTD(dec, &doc); err != nil {
		return nil, fmt.Errorf("invalid nuspec: %w", err)
	}
	md := doc.Metadata
	m := &Manifest{
		ID:                       strings.TrimSpace(md.ID),
		Version:                  strings.TrimSpace(md.Version),
		Title:                    strings.TrimSpace(md.Title),
		Authors:                  strings.TrimSpace(md.Authors),
		Owners:                   strings.TrimSpace(md.Owners),
		Description:              strings.TrimSpace(md.Description),
		Summary:                  strings.TrimSpace(md.Summary),
		ReleaseNotes:             strings.TrimSpace(md.ReleaseNotes),
		Tags:                     strings.TrimSpace(md.Tags),
		ProjectURL:               strings.TrimSpace(md.ProjectURL),
		IconURL:                  strings.TrimSpace(md.IconURL),
		LicenseURL:               strings.TrimSpace(md.LicenseURL),
		RequireLicenseAcceptance: md.RequireLicenseAcceptance,
		DevelopmentDependency:    md.DevelopmentDependency,
		MinClientVersion:         strings.TrimSpace(md.MinClientVersion),
		RepositoryURL:            strings.TrimSpace(md.Repository.URL),
		RepositoryCommit:         strings.TrimSpace(md.Repository.Commit),
	}
	switch strings.ToLower(strings.TrimSpace(md.License.Type)) {
	case "expression":
		m.LicenseExpression = strings.TrimSpace(md.License.Value)
	case "file":
		m.LicenseFile = strings.TrimSpace(md.License.Value)
	}
	for _, t := range md.PackageTypes.Types {
		if n := strings.TrimSpace(t.Name); n != "" {
			m.PackageTypes = append(m.PackageTypes, n)
		}
	}
	for _, d := range md.Dependencies.Flat {
		if id := strings.TrimSpace(d.ID); id != "" {
			m.Dependencies = append(m.Dependencies, Dependency{ID: id, Range: strings.TrimSpace(d.Version)})
		}
	}
	for _, g := range md.Dependencies.Groups {
		tf := strings.TrimSpace(g.TargetFramework)
		if tf != "" {
			m.Frameworks = append(m.Frameworks, tf)
		}
		for _, d := range g.Deps {
			if id := strings.TrimSpace(d.ID); id != "" {
				m.Dependencies = append(m.Dependencies, Dependency{ID: id, Range: strings.TrimSpace(d.Version), TargetFramework: tf})
			}
		}
	}
	if m.ID == "" || m.Version == "" {
		return nil, errors.New("invalid nuspec: id and version are required")
	}
	if !ValidID(m.ID) {
		return nil, fmt.Errorf("invalid nuspec: %q is not a valid package ID", m.ID)
	}
	if _, err := NormalizeVersion(m.Version); err != nil {
		return nil, fmt.Errorf("invalid nuspec: %w", err)
	}
	return m, nil
}

// decodeNoDTD decodes the document, refusing DOCTYPE declarations (entity
// definitions have no place in a nuspec).
func decodeNoDTD(dec *xml.Decoder, v any) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.Directive:
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(t))), "DOCTYPE") {
				return errors.New("DOCTYPE is not allowed")
			}
		case xml.StartElement:
			return dec.DecodeElement(v, &t)
		}
	}
}

// Package is an opened .nupkg.
type Package struct {
	Manifest *Manifest
	// NuspecName is the manifest's file name in the archive.
	NuspecName string
	// Nuspec is the manifest as stored.
	Nuspec []byte
	// Files lists every file in the archive (slash-separated paths).
	Files []string
	// Signed reports a package signature (.signature.p7s).
	Signed bool
	zr     *zip.Reader
}

// Open reads a .nupkg: a zip archive with exactly one .nuspec at its root.
func Open(r io.ReaderAt, size int64) (*Package, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("not a NuGet package (zip): %w", err)
	}
	if len(zr.File) > MaxEntries {
		return nil, fmt.Errorf("package has %d files, more than the %d allowed", len(zr.File), MaxEntries)
	}
	p := &Package{zr: zr}
	var nuspec *zip.File
	for _, f := range zr.File {
		name := strings.ReplaceAll(f.Name, "\\", "/")
		if !safeEntry(name) {
			return nil, fmt.Errorf("package contains an unsafe path %q", f.Name)
		}
		p.Files = append(p.Files, name)
		if !strings.Contains(name, "/") {
			switch {
			case strings.EqualFold(path.Ext(name), ".nuspec"):
				if nuspec != nil {
					return nil, errors.New("package has more than one .nuspec at its root")
				}
				nuspec = f
			case strings.EqualFold(name, ".signature.p7s"):
				p.Signed = true
			}
		}
	}
	if nuspec == nil {
		return nil, errors.New("package has no .nuspec at its root")
	}
	if nuspec.UncompressedSize64 > MaxNuspecBytes {
		return nil, errors.New("the .nuspec is larger than 1 MiB")
	}
	rc, err := nuspec.Open()
	if err != nil {
		return nil, fmt.Errorf("read .nuspec: %w", err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, MaxNuspecBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read .nuspec: %w", err)
	}
	if len(raw) > MaxNuspecBytes {
		return nil, errors.New("the .nuspec is larger than 1 MiB")
	}
	m, err := ParseNuspec(strings.NewReader(string(raw)))
	if err != nil {
		return nil, err
	}
	p.Manifest, p.NuspecName, p.Nuspec = m, nuspec.Name, raw
	return p, nil
}

// safeEntry refuses absolute paths and traversal.
func safeEntry(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\x00") || (len(name) > 1 && name[1] == ':') {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// ReadFile returns one file of the package, at most limit bytes.
func (p *Package) ReadFile(name string, limit int64) ([]byte, error) {
	for _, f := range p.zr.File {
		if strings.ReplaceAll(f.Name, "\\", "/") != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		data, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return data[:limit], errTruncated
		}
		return data, nil
	}
	return nil, errors.New("file not in package")
}

var errTruncated = errors.New("file truncated at the read limit")

// IsTruncated reports whether ReadFile stopped at its limit.
func IsTruncated(err error) bool { return errors.Is(err, errTruncated) }

// ExecutionKind says how a file in a package can run code.
type ExecutionKind string

const (
	// InitScript is tools/init.ps1: run by Visual Studio's Package Manager
	// Console whenever the solution opens.
	InitScript ExecutionKind = "init_script"
	// InstallScript is tools/install.ps1 or uninstall.ps1: run on install or
	// removal in packages.config projects.
	InstallScript ExecutionKind = "install_script"
	// MSBuildImport is a .props or .targets file under build/,
	// buildTransitive/ or buildMultiTargeting/: imported into every project
	// that references the package, and so run on every build.
	MSBuildImport ExecutionKind = "msbuild_import"
)

// ExecutableFile is a file that runs when the package is used.
type ExecutableFile struct {
	Path string        `json:"path"`
	Kind ExecutionKind `json:"kind"`
}

// ExecutableFiles lists the files that run code when the package is
// restored, built or opened, the paths malicious NuGet packages use.
func (p *Package) ExecutableFiles() []ExecutableFile {
	var out []ExecutableFile
	for _, f := range p.Files {
		lower := strings.ToLower(f)
		switch {
		case lower == "tools/init.ps1" || (strings.HasPrefix(lower, "tools/") && strings.HasSuffix(lower, "/init.ps1")):
			out = append(out, ExecutableFile{Path: f, Kind: InitScript})
		case lower == "tools/install.ps1" || lower == "tools/uninstall.ps1" ||
			(strings.HasPrefix(lower, "tools/") && (strings.HasSuffix(lower, "/install.ps1") || strings.HasSuffix(lower, "/uninstall.ps1"))):
			out = append(out, ExecutableFile{Path: f, Kind: InstallScript})
		case (strings.HasPrefix(lower, "build/") || strings.HasPrefix(lower, "buildtransitive/") || strings.HasPrefix(lower, "buildmultitargeting/")) &&
			(strings.HasSuffix(lower, ".targets") || strings.HasSuffix(lower, ".props")):
			out = append(out, ExecutableFile{Path: f, Kind: MSBuildImport})
		}
	}
	return out
}

// Assemblies lists the .dll and .exe files.
func (p *Package) Assemblies() []string {
	var out []string
	for _, f := range p.Files {
		l := strings.ToLower(f)
		if strings.HasSuffix(l, ".dll") || strings.HasSuffix(l, ".exe") {
			out = append(out, f)
		}
	}
	return out
}

// PURL is the package URL of a NuGet package.
func PURL(id, version string) string {
	return "pkg:nuget/" + id + "@" + version
}
