package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/securestor/securestor/internal/sbom"
)

// stageAs exposes the file at path as name in a private directory, for tools that choose
// their parser by file name. It hard-links (no second plaintext copy), falling back to a
// symlink. Call cleanup when the tool has finished.
func stageAs(path, name string) (staged string, cleanup func(), err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", nil, fmt.Errorf("stage artifact: %w", err)
	}
	dir, err := os.MkdirTemp(filepath.Dir(abs), "scan-stage-")
	if err != nil {
		return "", nil, fmt.Errorf("stage artifact: %w", err)
	}
	cleanup = func() { os.RemoveAll(dir) }
	staged = filepath.Join(dir, name)
	if err := os.Link(abs, staged); err != nil {
		if err := os.Symlink(abs, staged); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("stage artifact: %w", err)
		}
	}
	return staged, cleanup, nil
}

func noCleanup() {}

// stageForSyft gives the pipeline's extensionless temp file a name whose extension Syft
// recognises: without one, Syft finds no packages in a JAR, wheel or npm tarball. A path
// that already has an extension (a generated SBOM, a POM) is used as it is.
func stageForSyft(path, original, artifactType string) (string, func(), error) {
	if ext := filepath.Ext(path); ext != "" && ext != ".crate" { // Syft does not know that a crate is a tar.gz
		return path, noCleanup, nil
	}
	head, err := readHead(path, 512)
	if err != nil {
		return "", nil, err
	}
	// Maven repositories name a POM <artifact>-<version>.pom; Syft reads only pom.xml.
	if lowerExt(original) == ".pom" {
		return stageAs(path, "pom.xml")
	}
	return stageAs(path, sbom.StageName(original, artifactType, head))
}

// blintAppExts are the app packages Blint opens only when the file name says so.
var blintAppExts = map[string]bool{
	".apk": true, ".aab": true, ".apks": true, ".xapk": true, ".apkm": true, ".ipa": true,
}

// stageForBlint names Android and iOS app packages, so Blint analyses the binaries inside
// instead of treating the package as one opaque file.
func stageForBlint(path, original string) (string, func(), error) {
	ext := lowerExt(original)
	if !blintAppExts[ext] || lowerExt(path) == ext {
		return path, noCleanup, nil
	}
	return stageAs(path, sbom.StageName(original[:len(original)-len(ext)], "", nil)+ext)
}

// isPlainText reports whether the file starts as text: no NUL or other control bytes that
// source code does not have. Every executable and archive format has some.
func isPlainText(path string) bool {
	head, err := readHead(path, sniffHeadSize)
	if err != nil || len(head) == 0 {
		return false
	}
	return !strings.ContainsFunc(string(head), func(r rune) bool {
		return r < 0x20 && !strings.ContainsRune("\t\n\r\f\x1b", r)
	})
}
