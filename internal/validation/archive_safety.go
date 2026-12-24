package validation

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// DecompressionLimits defines limits for safe decompression
type DecompressionLimits struct {
	MaxDecompressedSize   int64 // Maximum total decompressed size (e.g., 10GB)
	MaxDecompressionRatio int   // Maximum compression ratio (e.g., 100x)
	MaxFiles              int   // Maximum number of files in archive
	MaxFileSize           int64 // Maximum size of a single file
}

// DefaultDecompressionLimits returns safe default limits
func DefaultDecompressionLimits() DecompressionLimits {
	return DecompressionLimits{
		MaxDecompressedSize:   10 * 1024 * 1024 * 1024, // 10GB
		MaxDecompressionRatio: 100,                     // 100x
		MaxFiles:              10000,                   // 10,000 files
		MaxFileSize:           5 * 1024 * 1024 * 1024,  // 5GB per file
	}
}

// ValidateArchiveSafety checks an archive file for zip bomb characteristics
// without fully extracting it
func ValidateArchiveSafety(archivePath string, limits DecompressionLimits) error {
	// Get compressed size
	compressedSize, err := getFileSize(archivePath)
	if err != nil {
		return fmt.Errorf("failed to get file size: %w", err)
	}

	// Determine archive type by extension
	ext := strings.ToLower(filepath.Ext(archivePath))

	switch ext {
	case ".zip":
		return validateZipSafety(archivePath, compressedSize, limits)
	case ".tar":
		return validateTarSafety(archivePath, compressedSize, limits)
	case ".gz", ".gzip":
		return validateGzipSafety(archivePath, compressedSize, limits)
	case ".tgz", ".tar.gz":
		return validateTarGzSafety(archivePath, compressedSize, limits)
	default:
		// Unknown archive type, skip validation
		return nil
	}
}

// validateZipSafety validates a ZIP archive
func validateZipSafety(zipPath string, compressedSize int64, limits DecompressionLimits) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("failed to open zip: %w", err)
	}
	defer r.Close()
	if err := validateZipEntries(&r.Reader, compressedSize, limits); err != nil {
		return err
	}
	for _, f := range r.File {
		// Check for path traversal attempts
		if strings.Contains(f.Name, "..") {
			return fmt.Errorf("security violation: path traversal detected in filename: %s", f.Name)
		}
	}
	return nil
}

// IsZipBomb checks a file that is a ZIP under another name (JAR, wheel, APK, .npz) for
// extreme decompressed size, before it is stored. It returns nil for anything else. The number
// of files is not judged: large JARs hold tens of thousands.
func IsZipBomb(f io.ReaderAt, size int64, limits DecompressionLimits) error {
	r, err := zip.NewReader(f, size)
	if err != nil {
		return nil // not a ZIP
	}
	limits.MaxFiles = math.MaxInt
	return validateZipEntries(r, size, limits)
}

// validateZipEntries checks the number and sizes of a ZIP's entries.
func validateZipEntries(r *zip.Reader, compressedSize int64, limits DecompressionLimits) error {
	var totalSize int64
	fileCount := len(r.File)

	// Check file count
	if fileCount > limits.MaxFiles {
		return fmt.Errorf("zip bomb detected: archive contains %d files (limit: %d)", fileCount, limits.MaxFiles)
	}

	// Calculate total uncompressed size
	for _, f := range r.File {
		// Check individual file size (before adding: a false huge size would overflow the sum)
		if f.UncompressedSize64 > uint64(limits.MaxFileSize) {
			return fmt.Errorf("zip bomb detected: file %s exceeds size limit (%d bytes > %d bytes)",
				f.Name, f.UncompressedSize64, limits.MaxFileSize)
		}
		totalSize += int64(f.UncompressedSize64)
	}

	// Check total decompressed size
	if totalSize > limits.MaxDecompressedSize {
		return fmt.Errorf("zip bomb detected: total uncompressed size (%d bytes) exceeds limit (%d bytes)",
			totalSize, limits.MaxDecompressedSize)
	}

	// Check compression ratio
	if compressedSize > 0 {
		ratio := float64(totalSize) / float64(compressedSize)
		if ratio > float64(limits.MaxDecompressionRatio) {
			return fmt.Errorf("zip bomb detected: compression ratio (%.2fx) exceeds limit (%dx)",
				ratio, limits.MaxDecompressionRatio)
		}
	}

	return nil
}

// validateTarSafety validates a TAR archive
func validateTarSafety(tarPath string, compressedSize int64, limits DecompressionLimits) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return fmt.Errorf("failed to open tar: %w", err)
	}
	defer f.Close()

	tr := tar.NewReader(f)

	var totalSize int64
	fileCount := 0

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read tar: %w", err)
		}

		fileCount++

		// Check file count
		if fileCount > limits.MaxFiles {
			return fmt.Errorf("tar bomb detected: archive contains more than %d files", limits.MaxFiles)
		}

		totalSize += header.Size

		// Check individual file size
		if header.Size > limits.MaxFileSize {
			return fmt.Errorf("tar bomb detected: file %s exceeds size limit (%d bytes > %d bytes)",
				header.Name, header.Size, limits.MaxFileSize)
		}

		// Check for path traversal
		if strings.Contains(header.Name, "..") {
			return fmt.Errorf("security violation: path traversal detected in filename: %s", header.Name)
		}
	}

	// Check total decompressed size
	if totalSize > limits.MaxDecompressedSize {
		return fmt.Errorf("tar bomb detected: total size (%d bytes) exceeds limit (%d bytes)",
			totalSize, limits.MaxDecompressedSize)
	}

	// Check compression ratio (tar is uncompressed, so ratio should be ~1)
	// Skip this check for plain tar files

	return nil
}

// validateGzipSafety validates a GZIP file
func validateGzipSafety(gzipPath string, compressedSize int64, limits DecompressionLimits) error {
	f, err := os.Open(gzipPath)
	if err != nil {
		return fmt.Errorf("failed to open gzip: %w", err)
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gr.Close()

	// For gzip, we need to read it to estimate size
	// Use a limited reader to prevent reading too much
	maxRead := limits.MaxDecompressedSize
	if maxRead > 100*1024*1024 { // Cap at 100MB for safety estimation
		maxRead = 100 * 1024 * 1024
	}

	buffer := make([]byte, 32*1024) // 32KB buffer
	var totalRead int64

	for totalRead < maxRead {
		n, err := gr.Read(buffer)
		totalRead += int64(n)

		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read gzip: %w", err)
		}

		// If we've read more than the limit, it's a bomb
		if totalRead > limits.MaxDecompressedSize {
			return fmt.Errorf("gzip bomb detected: decompressed size exceeds %d bytes", limits.MaxDecompressedSize)
		}
	}

	// Check compression ratio
	if compressedSize > 0 && totalRead > 0 {
		ratio := float64(totalRead) / float64(compressedSize)
		if ratio > float64(limits.MaxDecompressionRatio) {
			return fmt.Errorf("gzip bomb detected: compression ratio (%.2fx) exceeds limit (%dx)",
				ratio, limits.MaxDecompressionRatio)
		}
	}

	return nil
}

// validateTarGzSafety validates a TAR.GZ archive
func validateTarGzSafety(tgzPath string, compressedSize int64, limits DecompressionLimits) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return fmt.Errorf("failed to open tar.gz: %w", err)
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)

	var totalSize int64
	fileCount := 0

	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read tar.gz: %w", err)
		}

		fileCount++

		// Check file count
		if fileCount > limits.MaxFiles {
			return fmt.Errorf("tar.gz bomb detected: archive contains more than %d files", limits.MaxFiles)
		}

		totalSize += header.Size

		// Check individual file size
		if header.Size > limits.MaxFileSize {
			return fmt.Errorf("tar.gz bomb detected: file %s exceeds size limit",
				header.Name)
		}

		// Check for path traversal
		if strings.Contains(header.Name, "..") {
			return fmt.Errorf("security violation: path traversal detected in filename: %s", header.Name)
		}

		// Check running total to fail fast
		if totalSize > limits.MaxDecompressedSize {
			return fmt.Errorf("tar.gz bomb detected: total size exceeds limit")
		}
	}

	// Check compression ratio
	if compressedSize > 0 {
		ratio := float64(totalSize) / float64(compressedSize)
		if ratio > float64(limits.MaxDecompressionRatio) {
			return fmt.Errorf("tar.gz bomb detected: compression ratio (%.2fx) exceeds limit (%dx)",
				ratio, limits.MaxDecompressionRatio)
		}
	}

	return nil
}

// getFileSize returns the size of a file in bytes
func getFileSize(filePath string) (int64, error) {
	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return 0, err
	}
	return fileInfo.Size(), nil
}

// IsArchiveFile checks if a file is a supported archive type
func IsArchiveFile(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	archives := []string{".zip", ".tar", ".gz", ".gzip", ".tgz", ".tar.gz", ".bz2", ".tar.bz2"}

	for _, archiveExt := range archives {
		if ext == archiveExt {
			return true
		}
	}

	// Check for double extensions like .tar.gz
	if strings.Contains(filename, ".tar.") {
		return true
	}

	return false
}
