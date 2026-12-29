// Package rpm checks RPM packages and writes the index files of a YUM (DNF) repository.
package rpm

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/securestor/securestor/internal/unpack"
)

var (
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+~^]+$`) // also of a release
	archRe    = regexp.MustCompile(`^[a-z0-9_]+$`)
	channelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
)

// ValidChannel reports whether s can be the name of a channel, the folder a client points at.
func ValidChannel(s string) bool { return channelRe.MatchString(s) }

// Package is what an RPM file says about itself.
type Package struct {
	Name             string
	Epoch            uint32
	Version, Release string
	Arch             string // "src" for a source package
	Summary          string

	header, signature      *header
	headerStart, headerEnd int64
	size                   int64
}

// ArtifactVersion is "[<epoch>:]<version>-<release>.<architecture>", as dnf writes it. An
// epoch of 0 means the same as none.
func (p *Package) ArtifactVersion() string {
	v := p.Version + "-" + p.Release + "." + p.Arch
	if p.Epoch > 0 {
		v = strconv.FormatUint(uint64(p.Epoch), 10) + ":" + v
	}
	return v
}

// Path is where a channel has the file. The usual file name leaves out the epoch, so that is a
// folder.
func Path(name, artifactVersion string) string {
	epoch, rest, ok := strings.Cut(artifactVersion, ":")
	if !ok {
		epoch, rest = "0", artifactVersion
	}
	return "Packages/" + epoch + "/" + name + "-" + rest + ".rpm"
}

// ParsePath is the reverse of Path.
func ParsePath(p string) (name, artifactVersion string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) != 3 {
		return "", "", false
	}
	// Neither the version nor the release can contain "-"
	release := strings.LastIndexByte(parts[2], '-')
	if release < 1 {
		return "", "", false
	}
	version := strings.LastIndexByte(parts[2][:release], '-')
	if version < 1 {
		return "", "", false
	}
	name, artifactVersion = parts[2][:version], strings.TrimSuffix(parts[2][version+1:], ".rpm")
	if parts[1] != "0" {
		artifactVersion = parts[1] + ":" + artifactVersion
	}
	return name, artifactVersion, Path(name, artifactVersion) == p
}

// Read checks an RPM file and reads its header.
func Read(r io.ReaderAt, size int64) (*Package, error) {
	l, err := unpack.ReadRPMLayout(r, size)
	if err != nil {
		return nil, errors.New("the file is not an RPM package, or it is damaged")
	}
	p := &Package{headerStart: l.Header, headerEnd: l.Payload, size: size}
	if p.signature, err = readHeader(r, l.Signature, l.SignatureEnd); err != nil {
		return nil, err
	}
	if p.header, err = readHeader(r, l.Header, l.Payload); err != nil {
		return nil, err
	}
	if want := p.signature.number(sigLongSize, sigSize); want > 0 && want != size-l.Header {
		return nil, errors.New("the package is damaged: it does not have the size it states")
	}
	h := p.header
	p.Name, p.Version, p.Release = h.text(tagName), h.text(tagVersion), h.text(tagRelease)
	p.Arch, p.Summary = h.text(tagArch), h.text(tagSummary)
	if e := h.numbers(tagEpoch); len(e) > 0 {
		p.Epoch = uint32(e[0]) // a 32-bit tag
	}
	if !h.has(tagSourceRPM) { // so does rpm tell them apart
		p.Arch = "src"
		if h.has(tagNoSource) || h.has(tagNoPatch) {
			p.Arch = "nosrc"
		}
	}
	if !nameRe.MatchString(p.Name) {
		return nil, fmt.Errorf("invalid package name %q", p.Name)
	}
	if !versionRe.MatchString(p.Version) {
		return nil, fmt.Errorf("invalid version %q", p.Version)
	}
	if !versionRe.MatchString(p.Release) {
		return nil, fmt.Errorf("invalid release %q", p.Release)
	}
	if !archRe.MatchString(p.Arch) {
		return nil, fmt.Errorf("invalid architecture %q", p.Arch)
	}
	if _, err := p.files(); err != nil {
		return nil, err
	}
	return p, nil
}

type file struct{ typ, path string } // typ is "", "dir" or "ghost"

func (p *Package) files() ([]file, error) {
	h := p.header
	paths := h.strings(tagOldFileNames)
	if h.has(tagBaseNames) {
		base, dirs, index := h.strings(tagBaseNames), h.strings(tagDirNames), h.numbers(tagDirIndexes)
		if len(base) != len(index) {
			return nil, errDamaged
		}
		paths = make([]string, len(base))
		total := 0
		for i, b := range base {
			if index[i] >= uint64(len(dirs)) {
				return nil, errDamaged
			}
			// Many files can name one long folder
			if total += len(dirs[index[i]]) + len(b); total > maxHeader {
				return nil, errLarge
			}
			paths[i] = dirs[index[i]] + b
		}
	}
	modes, flags := h.numbers(tagFileModes), h.numbers(tagFileFlags)
	out := make([]file, len(paths))
	for i, path := range paths {
		out[i].path = path
		if i < len(flags) && flags[i]&(1<<6) != 0 {
			out[i].typ = "ghost"
		}
		if i < len(modes) && modes[i]&0o170000 == 0o040000 {
			out[i].typ = "dir"
		}
	}
	return out, nil
}

// inPrimary reports whether the short package list has the file, too. Clients read the full
// file lists only when a dependency needs another file.
func inPrimary(path string) bool {
	return strings.HasPrefix(path, "/etc/") || strings.Contains(path, "bin/") || path == "/usr/lib/sendmail"
}

// Fragments are a package's parts of the three lists in a repository.
type Fragments struct{ Primary, Files, Other []byte }

// Fragments writes the package's part of each list. sha256 is the checksum of the file in hex.
func (p *Package) Fragments(sha256 string) (Fragments, error) {
	files, err := p.files()
	if err != nil {
		return Fragments{}, err
	}
	var f Fragments
	f.Primary = p.primary(sha256, files)

	var w xmlWriter
	version := attrs("epoch", strconv.FormatUint(uint64(p.Epoch), 10), "ver", p.Version, "rel", p.Release)
	start := "<package" + attrs("pkgid", sha256, "name", p.Name, "arch", p.Arch) + ">\n  <version" + version + "/>\n"
	w.WriteString(start)
	w.files("  ", files)
	w.WriteString("</package>\n")
	f.Files = bytes.Clone(w.Bytes())

	w.Reset()
	w.WriteString(start)
	times, names, texts := p.header.numbers(tagChangelogTime), p.header.strings(tagChangelogName), p.header.strings(tagChangelogText)
	n := min(len(times), len(names), len(texts), 10) // the latest are first in the package, and last in the list
	for i := n - 1; i >= 0; i-- {
		w.element("  ", "changelog", texts[i], "author", names[i], "date", strconv.FormatUint(times[i], 10))
	}
	w.WriteString("</package>\n")
	f.Other = w.Bytes()
	return f, nil
}

func (p *Package) primary(sha256 string, files []file) []byte {
	h := p.header
	built := strconv.FormatInt(h.number(tagBuildTime), 10)
	size := func(n int64) string { return strconv.FormatInt(n, 10) }
	var w xmlWriter
	w.WriteString("<package type=\"rpm\">\n")
	w.element("  ", "name", p.Name)
	w.element("  ", "arch", p.Arch)
	w.element("  ", "version", "", "epoch", strconv.FormatUint(uint64(p.Epoch), 10), "ver", p.Version, "rel", p.Release)
	w.element("  ", "checksum", sha256, "type", "sha256", "pkgid", "YES")
	w.element("  ", "summary", p.Summary)
	w.element("  ", "description", h.text(tagDescription))
	w.element("  ", "packager", h.text(tagPackager))
	w.element("  ", "url", h.text(tagURL))
	w.element("  ", "time", "", "file", built, "build", built)
	w.element("  ", "size", "", "package", size(p.size), "installed", size(h.number(tagLongSize, tagSize)),
		"archive", size(max(p.signature.number(sigLongArchiveSize, sigPayloadSize), h.number(tagArchiveSize))))
	w.element("  ", "location", "", "href", Path(p.Name, p.ArtifactVersion()))
	w.WriteString("  <format>\n")
	w.element("    ", "rpm:license", h.text(tagLicense))
	w.element("    ", "rpm:vendor", h.text(tagVendor))
	w.element("    ", "rpm:group", h.text(tagGroup))
	w.element("    ", "rpm:buildhost", h.text(tagBuildHost))
	w.element("    ", "rpm:sourcerpm", h.text(tagSourceRPM))
	w.element("    ", "rpm:header-range", "", "start", size(p.headerStart), "end", size(p.headerEnd))
	for _, r := range relations {
		w.relation(h, r)
	}
	var short []file
	for _, f := range files {
		if inPrimary(f.path) {
			short = append(short, f)
		}
	}
	w.files("    ", short)
	w.WriteString("  </format>\n</package>\n")
	return w.Bytes()
}

// relation is a kind of dependency, with the tags of its three parallel lists.
type relation struct {
	element              string
	name, flags, version uint32
}

var relations = []relation{
	{"provides", 1047, 1112, 1113},
	{"requires", 1049, 1048, 1050},
	{"conflicts", 1054, 1053, 1055},
	{"obsoletes", 1090, 1114, 1115},
	{"suggests", 5049, 5051, 5050},
	{"enhances", 5055, 5057, 5056},
	{"recommends", 5046, 5048, 5047},
	{"supplements", 5052, 5054, 5053},
}

var comparisons = map[uint64]string{2: "LT", 4: "GT", 8: "EQ", 10: "LE", 12: "GE"}

func (w *xmlWriter) relation(h *header, r relation) {
	names, flags, versions := h.strings(r.name), h.numbers(r.flags), h.strings(r.version)
	seen := map[string]bool{}
	for i, name := range names {
		var flag uint64
		a := []string{"name", name}
		if i < len(flags) {
			flag = flags[i]
		}
		if cmp := comparisons[flag&0xf]; cmp != "" && i < len(versions) && versions[i] != "" {
			epoch, rest, ok := strings.Cut(versions[i], ":")
			if !ok {
				epoch, rest = "0", versions[i]
			}
			a = append(a, "flags", cmp, "epoch", epoch)
			ver, rel, ok := strings.Cut(rest, "-")
			if a = append(a, "ver", ver); ok {
				a = append(a, "rel", rel)
			}
		}
		if r.element == "requires" {
			if strings.HasPrefix(name, "rpmlib(") { // features of rpm, which rpm checks itself
				continue
			}
			if flag&(1<<6|1<<9|1<<10) != 0 { // needed before the package or for its scripts
				a = append(a, "pre", "1")
			}
		}
		line := "      <rpm:entry" + attrs(a...) + "/>\n"
		if seen[line] {
			continue
		}
		if len(seen) == 0 {
			w.WriteString("    <rpm:" + r.element + ">\n")
		}
		seen[line] = true
		w.WriteString(line)
	}
	if len(seen) > 0 {
		w.WriteString("    </rpm:" + r.element + ">\n")
	}
}

type xmlWriter struct{ bytes.Buffer }

func (w *xmlWriter) element(indent, name, text string, attributes ...string) {
	w.WriteString(indent + "<" + name + attrs(attributes...))
	if text == "" {
		w.WriteString("/>\n")
		return
	}
	w.WriteString(">" + escape(text) + "</" + name + ">\n")
}

func (w *xmlWriter) files(indent string, files []file) {
	for _, f := range files {
		if f.typ == "" {
			w.element(indent, "file", f.path)
		} else {
			w.element(indent, "file", f.path, "type", f.typ)
		}
	}
}

func attrs(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString(" " + pairs[i] + `="` + escape(pairs[i+1]) + `"`)
	}
	return b.String()
}

// escape also replaces what XML cannot hold, such as text that is not UTF-8.
func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a Builder does not fail
	return b.String()
}
