// Package gomodule checks Go module zips and writes them the way the go command does, so
// that a module published here has the same go.sum line as one fetched from its Git host.
package gomodule

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb/dirhash"
	modzip "golang.org/x/mod/zip"
)

const (
	// MaxZip is the largest module zip the go command accepts, packed or unpacked.
	MaxZip = modzip.MaxZipFile
	// MaxGoMod caps go.mod, which is kept with the artifact's record. The go command
	// allows 16 MiB; real files are a few kilobytes.
	MaxGoMod = 1 << 20

	maxEntries = 100_000
)

// Metadata keys stored with each version.
const (
	MetaGoMod    = "go_mod"     // content of go.mod
	MetaSum      = "go_sum"     // hash of the module in go.sum ("h1:...")
	MetaGoModSum = "go_mod_sum" // hash of its go.mod in go.sum
	MetaTime     = "go_time"    // time of the version, RFC 3339
)

// Module is a checked module version.
type Module struct {
	Path, Version string
	GoMod         []byte
	Sum, GoModSum string
}

// CheckVersion reports whether path and version name a module version: a valid path, a
// canonical semantic version, and a major version that fits the path (v2 needs /v2).
func CheckVersion(modPath, version string) error {
	if err := module.CheckPath(modPath); err != nil {
		return err
	}
	if want := module.CanonicalVersion(version); want != version {
		if want == "" {
			return fmt.Errorf("version %q is not a semantic version such as v1.2.3", version)
		}
		return fmt.Errorf("version %q must be written as %s", version, want)
	}
	return module.Check(modPath, version)
}

// Prefix is the folder every file of the module zip is in.
func Prefix(modPath, version string) string { return modPath + "@" + version + "/" }

// zipEntry is a file of the uploaded zip, named relative to the module's root.
type zipEntry struct {
	name string
	f    *zip.File
}

func (e zipEntry) Path() string                 { return e.name }
func (e zipEntry) Lstat() (os.FileInfo, error)  { return e.f.FileInfo(), nil }
func (e zipEntry) Open() (io.ReadCloser, error) { return e.f.Open() }

// Build checks the zip in src and writes the module zip to dst, which must be empty. It
// leaves out what the go command leaves out: vendored packages, nested modules and symbolic
// links. The input may therefore be the output of `git archive`.
func Build(dst *os.File, src io.ReaderAt, size int64, modPath, version string) (*Module, error) {
	if err := CheckVersion(modPath, version); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(src, size)
	if err != nil {
		return nil, errors.New("the file is not a zip archive")
	}
	if len(zr.File) > maxEntries {
		return nil, fmt.Errorf("the zip has more than %d entries", maxEntries)
	}
	prefix := Prefix(modPath, version)
	var files []modzip.File
	var goMod *zip.File
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		name, ok := strings.CutPrefix(f.Name, prefix)
		if !ok {
			return nil, fmt.Errorf("the file %q is not in the folder %q: create the zip with git archive --prefix=%s", f.Name, prefix, prefix)
		}
		if name == "go.mod" {
			// Before anything reads it: the size is what a reader can unpack at most
			if f.UncompressedSize64 > MaxGoMod {
				return nil, fmt.Errorf("go.mod is larger than %d bytes", MaxGoMod)
			}
			goMod = f
		}
		files = append(files, zipEntry{name, f})
	}
	if len(files) == 0 {
		return nil, errors.New("the zip has no files")
	}

	m := &Module{Path: modPath, Version: version}
	if m.GoMod, err = readGoMod(goMod, modPath, version); err != nil {
		return nil, err
	}
	if err := modzip.Create(dst, module.Version{Path: modPath, Version: version}, files); err != nil {
		return nil, err
	}
	if m.Sum, err = dirhash.HashZip(dst.Name(), dirhash.Hash1); err != nil {
		return nil, err
	}
	m.GoModSum, err = dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(m.GoMod)), nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// readGoMod returns the module's go.mod. A module without one gets the single line the go
// command assumes.
func readGoMod(f *zip.File, modPath, version string) ([]byte, error) {
	if f == nil {
		return []byte("module " + modfile.AutoQuote(modPath) + "\n"), nil
	}
	if strings.HasSuffix(version, "+incompatible") {
		return nil, fmt.Errorf("a module with a go.mod cannot use +incompatible: its path must end in /%s", semver.Major(version))
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("cannot read go.mod: %w", err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, MaxGoMod+1))
	if err != nil || len(data) > MaxGoMod {
		return nil, errors.New("cannot read go.mod")
	}
	mf, err := modfile.ParseLax("go.mod", data, nil)
	if err != nil {
		return nil, fmt.Errorf("invalid go.mod: %w", err)
	}
	if mf.Module == nil {
		return nil, errors.New("go.mod has no module line")
	}
	if mf.Module.Mod.Path != modPath {
		return nil, fmt.Errorf("go.mod declares the module as %q, not %q", mf.Module.Mod.Path, modPath)
	}
	return data, nil
}

// Metadata is what is stored with the artifact, published at now.
func (m *Module) Metadata(now time.Time) map[string]interface{} {
	if t, err := module.PseudoVersionTime(m.Version); err == nil {
		now = t
	}
	return map[string]interface{}{
		MetaGoMod:           string(m.GoMod),
		MetaSum:             m.Sum,
		MetaGoModSum:        m.GoModSum,
		MetaTime:            now.UTC().Format(time.RFC3339),
		"original_filename": m.FileName(),
		"file_extension":    ".zip",
	}
}

// FileName is a file name for the module zip, such as toml-v1.4.0.zip.
func (m *Module) FileName() string {
	base, _, ok := module.SplitPathVersion(m.Path)
	if !ok {
		base = m.Path
	}
	return path.Base(base) + "-" + m.Version + ".zip"
}

// Listed returns the versions for a module's version list, lowest first. Pseudo-versions
// are left out, as the protocol asks.
func Listed(versions []string) []string {
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		if semver.IsValid(v) && !module.IsPseudoVersion(v) {
			out = append(out, v)
		}
	}
	semver.Sort(out)
	return out
}

// Latest picks the version for a module's @latest: the highest release, else the highest
// pre-release, else the highest pseudo-version. It is "" for no versions.
func Latest(versions []string) string {
	rank := func(v string) int {
		switch {
		case module.IsPseudoVersion(v):
			return 0
		case semver.Prerelease(v) != "":
			return 1
		}
		return 2
	}
	best := ""
	for _, v := range versions {
		if !semver.IsValid(v) {
			continue
		}
		if best == "" || rank(v) > rank(best) || rank(v) == rank(best) && semver.Compare(v, best) > 0 {
			best = v
		}
	}
	return best
}
