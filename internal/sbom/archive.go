package sbom

import (
	"archive/zip"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// maxCandidates bounds how many SBOM-looking entries are parsed from one archive.
const maxCandidates = 8

// Found is an SBOM located inside an archive.
type Found struct {
	// Path is the entry name inside the archive.
	Path string
	// Data is the raw document, exactly as stored in the archive.
	Data []byte
	Doc  *Document
}

// FindInZip locates and validates the SBOM bundled in a zip archive without extracting
// anything to disk. Entries with unsafe names, symlinks and directories are ignored, and
// at most MaxDocumentBytes is read from any entry, so a hostile archive cannot escape the
// destination or exhaust memory.
//
// It returns ErrNotFound when the file is not a zip or holds no SBOM-named entry. When
// SBOM-named entries exist but none is a valid document, the error wraps the failure of
// the most preferred one (ErrInvalid or ErrTooLarge) so callers can tell "missing" from
// "present but unusable".
func FindInZip(zipPath string) (*Found, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("%w: not a readable zip archive", ErrNotFound)
	}
	defer zr.Close()

	var candidates []*zip.File
	for _, f := range zr.File {
		if isSBOMEntry(f) {
			candidates = append(candidates, f)
		}
	}
	if len(candidates) == 0 {
		return nil, ErrNotFound
	}

	// Prefer the shallowest entry (a root-level sbom.json over a vendored one), then name order.
	sort.SliceStable(candidates, func(i, j int) bool {
		di, dj := strings.Count(candidates[i].Name, "/"), strings.Count(candidates[j].Name, "/")
		if di != dj {
			return di < dj
		}
		return candidates[i].Name < candidates[j].Name
	})
	if len(candidates) > maxCandidates {
		candidates = candidates[:maxCandidates]
	}

	var firstErr error
	for _, f := range candidates {
		data, err := readEntry(f)
		if err == nil {
			var doc *Document
			if doc, err = Parse(data); err == nil {
				return &Found{Path: f.Name, Data: data, Doc: doc}, nil
			}
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil, firstErr
}

func readEntry(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: entry exceeds %d MiB", ErrTooLarge, MaxDocumentBytes>>20)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read entry", ErrInvalid)
	}
	defer rc.Close()
	// The header size is attacker-controlled, so the read itself is capped too.
	data, err := io.ReadAll(io.LimitReader(rc, MaxDocumentBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read entry", ErrInvalid)
	}
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: entry exceeds %d MiB", ErrTooLarge, MaxDocumentBytes>>20)
	}
	return data, nil
}

// isSBOMEntry reports whether the entry is a regular file with a conventional SBOM name.
func isSBOMEntry(f *zip.File) bool {
	if f.FileInfo().IsDir() || !f.Mode().IsRegular() || !safeEntryName(f.Name) {
		return false
	}
	base := strings.ToLower(path.Base(f.Name))
	switch base {
	case "bom.json", "sbom.json":
		return true
	}
	for _, suffix := range []string{".cdx.json", ".spdx.json", ".sbom.json", "-sbom.json", "_sbom.json"} {
		if strings.HasSuffix(base, suffix) {
			return true
		}
	}
	return false
}

// safeEntryName rejects absolute paths, drive letters, backslashes and ".." segments.
func safeEntryName(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") || strings.Contains(name, ":") {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}
