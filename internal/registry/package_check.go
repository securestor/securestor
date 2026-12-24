package registry

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"regexp"
	"strings"
)

// Checks that an uploaded package is one. A file clients cannot install would take its version
// for good, since published versions are immutable, and scans of it would find nothing.

const packageMaxWalk = 2 << 30 // decompressed bytes read to find the manifest

// checkNPMTarball requires a gzipped tar with a package.json in its top folder.
func checkNPMTarball(r io.Reader) error {
	found, err := tarHas(r, func(name string) bool { return name == "package.json" })
	if err != nil {
		return errors.New("the attachment is not a gzipped tarball")
	}
	if !found {
		return errors.New("the tarball has no package.json")
	}
	return nil
}

// checkPythonFile requires a readable wheel or source archive.
func checkPythonFile(f io.ReaderAt, size int64, filename string) error {
	switch {
	case strings.HasSuffix(filename, ".whl"), strings.HasSuffix(filename, ".zip"):
		zr, err := zip.NewReader(f, size)
		if err != nil {
			return errors.New("the file is not a zip archive")
		}
		if strings.HasSuffix(filename, ".zip") {
			return nil
		}
		for _, e := range zr.File {
			if dir, base, ok := strings.Cut(e.Name, "/"); ok && base == "METADATA" && strings.HasSuffix(dir, ".dist-info") {
				return nil
			}
		}
		return errors.New("the wheel has no .dist-info/METADATA")
	case strings.HasSuffix(filename, ".tar.gz"):
		if _, err := tarHas(io.NewSectionReader(f, 0, size), func(string) bool { return true }); err != nil {
			return errors.New("the file is not a gzipped tarball")
		}
	}
	return nil
}

// tarHas reports whether a gzipped tar has a file directly in its top folder that match
// accepts. It stops at the first one.
func tarHas(r io.Reader, match func(base string) bool) (bool, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return false, err
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, packageMaxWalk))
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF && n > 0 {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		parts := strings.Split(strings.TrimPrefix(h.Name, "./"), "/")
		if h.Typeflag == tar.TypeReg && len(parts) == 2 && match(parts[1]) {
			return true, nil
		}
	}
}

// Python versions (PEP 440), and the looser form old releases used.
var (
	pep440Re = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
		`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)
	pypiVersionRe = regexp.MustCompile(`^(?:\d+!)?[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	pypiPreNames  = map[string]string{"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}
)

// canonicalPyPIVersion returns one spelling for equal versions: 1.0-beta1 and 1b1 are the same.
func canonicalPyPIVersion(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return strings.Trim(regexp.MustCompile(`[-_.]+`).ReplaceAllString(v, "-"), "-")
	}
	num := func(s string) string {
		if s = strings.TrimLeft(s, "0"); s == "" {
			return "0"
		}
		return s
	}
	parts := strings.Split(m[2], ".")
	for i := range parts {
		parts[i] = num(parts[i])
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	out := num(m[1]) + "!" + strings.Join(parts, ".")
	if m[3] != "" {
		pre := m[3]
		if n, ok := pypiPreNames[pre]; ok {
			pre = n
		}
		out += pre + num(m[4])
	}
	if m[5] != "" {
		out += ".post" + num(m[5])
	} else if m[6] != "" {
		out += ".post" + num(m[7])
	}
	if m[8] != "" {
		out += ".dev" + num(m[9])
	}
	if m[10] != "" {
		out += "+" + pypiSepRe.ReplaceAllString(m[10], ".")
	}
	return out
}

// pypiFileMatches reports whether a distribution file name is for this project and version.
func pypiFileMatches(filename, project, version string) bool {
	want := canonicalPyPIVersion(version)
	same := func(v string) bool {
		// Escaping turned separators into "_": 1.0+cu118 may be written 1.0_cu118
		return canonicalPyPIVersion(v) == want || canonicalPyPIVersion(strings.Replace(v, "_", "+", 1)) == want
	}
	if stem, ok := strings.CutSuffix(filename, ".whl"); ok {
		parts := strings.Split(stem, "-") // name-version(-build)-python-abi-platform
		return (len(parts) == 5 || len(parts) == 6) && normalizePyPI(parts[0]) == project && same(parts[1])
	}
	stem := filename
	for _, ext := range []string{".tar.gz", ".tar.bz2", ".zip"} {
		stem = strings.TrimSuffix(stem, ext)
	}
	for i := range stem {
		if stem[i] == '-' && normalizePyPI(stem[:i]) == project && same(stem[i+1:]) {
			return true
		}
	}
	return false
}
