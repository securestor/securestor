// Package deb checks Debian packages and writes the index files of an APT repository.
package deb

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/securestor/securestor/internal/unpack"
)

const (
	maxControl     = 1 << 20
	maxControlTar  = 256 << 20 // unpacked: the control archive can hold large scripts
	maxControlFile = 10_000
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	// [epoch:]upstream[-revision], as dpkg accepts it
	versionRe = regexp.MustCompile(`^(?:[0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]*$`)
	archRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	placeRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~-]{0,63}$`)
	fieldRe   = regexp.MustCompile(`^[!-,.-9;-~][!-9;-~]*$`)
)

// indexFields describe the file in the index. A package must not bring its own.
var indexFields = map[string]bool{"filename": true, "size": true, "md5sum": true, "sha1": true, "sha256": true, "sha512": true}

// ValidPlace reports whether s can be the name of a suite or a component.
func ValidPlace(s string) bool { return placeRe.MatchString(s) }

// Package is what a .deb file says about itself.
type Package struct {
	Name    string
	Version string // without an epoch of 0, which means the same as none
	Arch    string
	// Control is the control file, without an empty line at the end.
	Control string
}

// Field returns a field of the control file, only its first line.
func (p *Package) Field(name string) string { return field(p.Control, name) }

func field(control, name string) string {
	for _, l := range strings.Split(control, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ArtifactVersion joins version and architecture: a repository can have one version for
// several architectures. Neither can contain "_".
func (p *Package) ArtifactVersion() string { return p.Version + "_" + p.Arch }

// PoolPath is where the repository has the file. The usual file name leaves out the epoch, so
// that is a folder.
func PoolPath(name, artifactVersion string) string {
	epoch, rest, ok := strings.Cut(artifactVersion, ":")
	if !ok {
		epoch, rest = "0", artifactVersion
	}
	return "pool/" + name + "/" + epoch + "/" + name + "_" + rest + ".deb"
}

// ParsePoolPath is the reverse of PoolPath.
func ParsePoolPath(p string) (name, artifactVersion string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 4 || parts[0] != "pool" {
		return "", "", false
	}
	rest, ok := strings.CutSuffix(parts[3], ".deb")
	if !ok {
		return "", "", false
	}
	if rest, ok = strings.CutPrefix(rest, parts[1]+"_"); !ok {
		return "", "", false
	}
	if parts[2] != "0" {
		rest = parts[2] + ":" + rest
	}
	return parts[1], rest, PoolPath(parts[1], rest) == p
}

// Read checks a .deb file and returns its control data.
func Read(r io.ReaderAt, size int64) (*Package, error) {
	members, err := unpack.ArMembers(r, size)
	if err != nil {
		return nil, errors.New("the file is not a Debian package, or it is damaged")
	}
	// dpkg ignores members that start with "_"
	kept := members[:0]
	for _, m := range members {
		if !strings.HasPrefix(m.Name, "_") {
			kept = append(kept, m)
		}
	}
	if len(kept) < 3 || kept[0].Name != "debian-binary" || !isTar(kept[1].Name, "control") || !isTar(kept[2].Name, "data") {
		return nil, errors.New("the file is not a Debian package: it needs debian-binary, control.tar and data.tar")
	}
	format := make([]byte, 2)
	if _, err := io.ReadFull(kept[0].Open(r), format); err != nil || string(format) != "2." {
		return nil, errors.New("the package has an unknown format; only 2.x is supported")
	}
	control, err := readControl(kept[1].Open(r))
	if err != nil {
		return nil, err
	}
	return parse(control)
}

func isTar(member, name string) bool {
	return member == name+".tar" || strings.HasPrefix(member, name+".tar.")
}

func readControl(r io.Reader) (string, error) {
	src, err := unpack.TarStream(r)
	if err != nil {
		return "", errors.New("the control archive cannot be read; gzip, xz, zstd and no compression are supported")
	}
	defer src.Close()
	limited := &io.LimitedReader{R: src, N: maxControlTar}
	tr := tar.NewReader(limited)
	for n := 0; n < maxControlFile; n++ {
		h, err := tr.Next()
		if err == io.EOF && limited.N > 0 {
			return "", errors.New("the package has no control file")
		}
		if err != nil {
			return "", errors.New("the control archive is damaged or too large")
		}
		if path.Clean(h.Name) != "control" {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return "", errors.New("the control file is not a regular file")
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxControl+1))
		if err != nil {
			return "", errors.New("the control archive is damaged")
		}
		if len(data) > maxControl {
			return "", fmt.Errorf("the control file is larger than %d bytes", maxControl)
		}
		return string(data), nil
	}
	return "", errors.New("the control archive has too many files")
}

func parse(control string) (*Package, error) {
	if strings.ContainsRune(control, 0) {
		return nil, errors.New("the control file is not text")
	}
	// Old packages have names in Latin-1
	control = strings.ToValidUTF8(strings.ReplaceAll(control, "\r\n", "\n"), "\uFFFD")
	control = strings.TrimRight(control, " \t\r\n")

	seen := map[string]bool{}
	for i, l := range strings.Split(control, "\n") {
		if strings.TrimSpace(l) == "" { // a line like this would start another package in the index
			return nil, errors.New("the control file has an empty line")
		}
		if l[0] == ' ' || l[0] == '\t' {
			if i == 0 {
				return nil, errors.New("the control file does not start with a field")
			}
			continue
		}
		k, _, ok := strings.Cut(l, ":")
		k = strings.ToLower(k)
		if !ok || !fieldRe.MatchString(k) {
			return nil, fmt.Errorf("line %d of the control file is not a field", i+1)
		}
		if seen[k] {
			return nil, fmt.Errorf("the control file has the field %q twice", k)
		}
		if indexFields[k] {
			return nil, fmt.Errorf("the control file has the field %q, which only an index may have", k)
		}
		seen[k] = true
	}

	p := &Package{Name: field(control, "Package"), Version: field(control, "Version"), Arch: field(control, "Architecture"), Control: control}
	if !nameRe.MatchString(p.Name) {
		return nil, fmt.Errorf("invalid package name %q", p.Name)
	}
	if !versionRe.MatchString(p.Version) {
		return nil, fmt.Errorf("invalid version %q", p.Version)
	}
	if !archRe.MatchString(p.Arch) || p.Arch == "source" || p.Arch == "any" {
		return nil, fmt.Errorf("invalid architecture %q", p.Arch)
	}
	if epoch, rest, ok := strings.Cut(p.Version, ":"); ok {
		if epoch = strings.TrimLeft(epoch, "0"); epoch != "" {
			rest = epoch + ":" + rest
		}
		p.Version = rest
	}
	return p, nil
}
