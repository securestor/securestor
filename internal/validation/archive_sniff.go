package validation

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
)

// ValidateArchiveContent checks a file by its content rather than its name,
// so artifacts that arrive without an archive extension (registry blobs,
// scanner temp files, JARs and wheels, which are ZIPs) get the same zip-bomb
// checks as browser uploads. Files that are not archives pass.
func ValidateArchiveContent(path string, limits DecompressionLimits) error {
	kind, err := sniffArchive(path)
	if err != nil {
		return err
	}
	size, err := getFileSize(path)
	if err != nil {
		return err
	}
	switch kind {
	case "zip":
		return validateZipSafety(path, size, limits)
	case "gzip":
		// Covers .tar.gz layers too: the tar check reads through the gzip stream
		// The stream itself: a run of zeros also reads as an empty tar, so the
		// ratio of the decompressed stream is always checked
		if err := validateGzipSafety(path, size, limits); err != nil {
			return err
		}
		err := validateTarGzSafety(path, size, limits)
		if err != nil && (strings.Contains(err.Error(), "bomb") || strings.Contains(err.Error(), "path traversal")) {
			return err
		}
		return nil // not a tar inside, or a valid one
	case "tar":
		return validateTarSafety(path, size, limits)
	}
	return nil
}

func sniffArchive(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	head := make([]byte, 262)
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return "zip", nil
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return "gzip", nil
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return "tar", nil
	}
	return "", nil
}
