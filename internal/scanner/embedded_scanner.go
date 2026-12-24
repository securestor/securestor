package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	embeddedIntegrityScannerName = "Embedded Integrity Scanner"
	firmwareScannerName          = "Firmware Analysis Scanner"

	// firmwareScanLimit bounds how much of an image is inspected for content patterns. For a
	// zip it is the total decompressed budget across all entries.
	firmwareScanLimit = 256 << 20
	entropyBlockSize  = 64 << 10

	// Zip entries are scanned in memory, never extracted, within these bounds.
	maxZipEntries   = 10000
	maxZipEntryScan = 64 << 20
	maxFindingPaths = 5
)

var embeddedTypes = []string{"firmware", "sdk", "fpga", "ota"}

func isEmbeddedType(t string) bool {
	for _, e := range embeddedTypes {
		if e == t {
			return true
		}
	}
	return false
}

var (
	pemPrivateKeyRe = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
	shadowHashRe    = regexp.MustCompile(`(?m)^[a-z_][a-z0-9_-]{0,31}:\$(?:1|5|6|y|2[aby])\$[./A-Za-z0-9$]{8,}:`)
	hardcodedCredRe = regexp.MustCompile(`(?i)(?:password|passwd|secret|api[_-]?key)\s*[=:]\s*["']?[^\s"']{6,}`)
)

// EmbeddedIntegrityScanner performs structural checks on firmware, SDK, FPGA and OTA artifacts.
type EmbeddedIntegrityScanner struct{}

func NewEmbeddedIntegrityScanner() *EmbeddedIntegrityScanner { return &EmbeddedIntegrityScanner{} }

func (s *EmbeddedIntegrityScanner) Name() string             { return embeddedIntegrityScannerName }
func (s *EmbeddedIntegrityScanner) SupportedTypes() []string { return embeddedTypes }
func (s *EmbeddedIntegrityScanner) IsAvailable() bool        { return true }
func (s *EmbeddedIntegrityScanner) Supports(t string) bool   { return isEmbeddedType(t) }

func (s *EmbeddedIntegrityScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	start := time.Now()
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}

	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	head = head[:n]

	h := sha256.New()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}

	var vulns []Vulnerability
	add := func(id, sev, title, desc string) {
		vulns = append(vulns, Vulnerability{
			ID: id, Severity: sev, Title: title, Description: desc,
			Package: artifactType, Version: "n/a",
		})
	}

	switch {
	case info.Size() == 0:
		add("EMBEDDED-EMPTY", "HIGH", "Empty artifact", "The artifact contains no data.")
	case isUniform(head, 0x00) || isUniform(head, 0xFF):
		add("EMBEDDED-BLANK", "HIGH", "Blank or erased image",
			"The image starts with a uniform 0x00/0xFF region, which indicates an erased or invalid image.")
	}

	if artifactType == "fpga" && info.Size() > 0 && !looksLikeBitstream(head) {
		add("EMBEDDED-FPGA-HEADER", "LOW", "Unrecognised FPGA bitstream header",
			"No known bitstream sync word or header was found. Verify the bitstream format and vendor tooling.")
	}

	if artifactType == "sdk" && isTruncatedArchive(head) {
		add("EMBEDDED-SDK-ARCHIVE", "MEDIUM", "Possibly corrupt SDK archive",
			"The SDK archive header is incomplete.")
	}

	res := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "1.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: vulns,
		ScanDuration:    time.Since(start).Seconds(),
		Metadata: map[string]interface{}{
			"sha256":     hex.EncodeToString(h.Sum(nil)),
			"size_bytes": info.Size(),
		},
	}
	res.Summary = calculateSummary(res.Vulnerabilities)
	return res, nil
}

// FirmwareAnalysisScanner inspects firmware images for embedded secrets and weak content.
type FirmwareAnalysisScanner struct{}

func NewFirmwareAnalysisScanner() *FirmwareAnalysisScanner { return &FirmwareAnalysisScanner{} }

func (s *FirmwareAnalysisScanner) Name() string             { return firmwareScannerName }
func (s *FirmwareAnalysisScanner) SupportedTypes() []string { return []string{"firmware", "ota"} }
func (s *FirmwareAnalysisScanner) IsAvailable() bool        { return true }
func (s *FirmwareAnalysisScanner) Supports(t string) bool   { return t == "firmware" || t == "ota" }

func (s *FirmwareAnalysisScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	start := time.Now()
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open artifact: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, firmwareScanLimit))
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	format := detectFirmwareFormat(data)
	entropy := shannonEntropy(data)

	var vulns []Vulnerability
	add := func(id, sev, title, desc string) {
		vulns = append(vulns, Vulnerability{
			ID: id, Severity: sev, Title: title, Description: desc,
			Package: artifactType, Version: "n/a",
		})
	}

	meta := map[string]interface{}{"format": format}
	var zipScan *zipScanResult
	if format == "zip" {
		// The compressed bytes hide the payload, so inspect each entry's content instead.
		if zs, err := scanZipEntries(ctx, artifactPath); err == nil {
			zipScan = zs
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}

	if zipScan != nil {
		for _, f := range zipScan.findings {
			add(f.id, f.severity, f.title, f.description)
		}
		meta["entries_scanned"] = zipScan.scanned
		meta["entries_skipped"] = zipScan.skipped
		meta["archive_truncated"] = zipScan.truncated
		if zipScan.truncated {
			add("FIRMWARE-ARCHIVE-PARTIAL", "LOW", "Archive only partially inspected",
				fmt.Sprintf("The archive exceeds the inspection limits (%d entries, %d MiB per entry, %d MiB in total); the remainder was not analysed.",
					maxZipEntries, maxZipEntryScan>>20, firmwareScanLimit>>20))
		}
	} else {
		for _, f := range analyseContent(data) {
			add(f.id, f.severity, f.title, f.description)
		}
		// Compressed or encrypted payloads are expected to be high entropy; flag only
		// when the format is unknown, as the content cannot then be analysed.
		if format == "unknown" && entropy > 7.5 && len(data) > entropyBlockSize {
			add("FIRMWARE-OPAQUE", "LOW", "Opaque high-entropy image",
				fmt.Sprintf("Image format is unrecognised and entropy is %.2f bits/byte; contents could not be inspected.", entropy))
		}
	}

	res := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "1.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: vulns,
		ScanDuration:    time.Since(start).Seconds(),
		Metadata:        meta,
	}
	meta["entropy"] = math.Round(entropy*100) / 100
	res.Summary = calculateSummary(res.Vulnerabilities)
	return res, nil
}

type contentFinding struct{ id, severity, title, description string }

// analyseContent checks one blob for embedded secrets.
func analyseContent(data []byte) []contentFinding {
	var out []contentFinding
	if pemPrivateKeyRe.Match(data) {
		out = append(out, contentFinding{"FIRMWARE-PRIVATE-KEY", "CRITICAL", "Private key embedded in firmware",
			"A PEM private key was found in the image. Anyone with the firmware can extract it."})
	}
	if shadowHashRe.Match(data) {
		out = append(out, contentFinding{"FIRMWARE-SHADOW-HASH", "HIGH", "Password hashes embedded in firmware",
			"Shadow-style password hashes were found. Default credentials enable remote compromise."})
	}
	if hardcodedCredRe.Match(data) {
		out = append(out, contentFinding{"FIRMWARE-HARDCODED-CRED", "MEDIUM", "Possible hard-coded credentials",
			"Strings resembling hard-coded passwords or API keys were found in the image."})
	}
	return out
}

type zipScanResult struct {
	findings  []contentFinding
	scanned   int
	skipped   int
	truncated bool
}

// scanZipEntries analyses the content of every regular entry of a zip in memory. Nothing is
// extracted to disk; entries with unsafe names, symlinks and directories are skipped, and the
// number of entries, the bytes read per entry and the total bytes read are all bounded, so a
// hostile archive cannot escape a directory or exhaust memory. Nested archives are not unpacked.
func scanZipEntries(ctx context.Context, zipPath string) (*zipScanResult, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	out := &zipScanResult{}
	paths := map[string][]string{}
	first := map[string]contentFinding{}
	var budget int64 = firmwareScanLimit

	for i, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i >= maxZipEntries || budget <= 0 {
			out.truncated = true
			break
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if !f.Mode().IsRegular() || !safeZipEntryName(f.Name) {
			out.skipped++
			continue
		}
		limit := int64(maxZipEntryScan)
		if limit > budget {
			limit = budget
		}
		if int64(f.UncompressedSize64) > limit {
			out.truncated = true
		}
		rc, err := f.Open()
		if err != nil {
			out.skipped++
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, limit))
		rc.Close()
		if err != nil {
			out.skipped++
			continue
		}
		budget -= int64(len(data))
		out.scanned++
		for _, cf := range analyseContent(data) {
			if _, ok := first[cf.id]; !ok {
				first[cf.id] = cf
			}
			paths[cf.id] = append(paths[cf.id], f.Name)
		}
	}

	// One finding per kind, naming the first few entries, keeps large archives readable.
	ids := make([]string, 0, len(first))
	for id := range first {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		cf := first[id]
		where := paths[id]
		shown := where
		if len(shown) > maxFindingPaths {
			shown = shown[:maxFindingPaths]
		}
		cf.description += " Found in: " + strings.Join(shown, ", ")
		if len(where) > len(shown) {
			cf.description += fmt.Sprintf(" and %d more", len(where)-len(shown))
		}
		cf.description += "."
		out.findings = append(out.findings, cf)
	}
	return out, nil
}

// safeZipEntryName rejects absolute paths, drive letters, backslashes and ".." segments.
func safeZipEntryName(name string) bool {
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

func isUniform(b []byte, v byte) bool {
	if len(b) < 512 {
		return false
	}
	for _, c := range b {
		if c != v {
			return false
		}
	}
	return true
}

func looksLikeBitstream(head []byte) bool {
	// Xilinx sync word, Intel/Altera RBF/POF and generic text headers.
	if bytes.Contains(head, []byte{0xAA, 0x99, 0x55, 0x66}) {
		return true
	}
	return bytes.HasPrefix(head, []byte{0x00, 0x09, 0x0F, 0xF0}) ||
		bytes.HasPrefix(head, []byte("#")) || bytes.HasPrefix(head, []byte("/*")) ||
		bytes.HasPrefix(head, []byte("Altera")) || bytes.HasPrefix(head, []byte("POF"))
}

func isTruncatedArchive(head []byte) bool {
	switch {
	case bytes.HasPrefix(head, []byte("PK")):
		return len(head) < 30
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return len(head) < 18
	}
	return false
}

func detectFirmwareFormat(d []byte) string {
	switch {
	case bytes.HasPrefix(d, []byte{0x27, 0x05, 0x19, 0x56}):
		return "uboot-uimage"
	case bytes.HasPrefix(d, []byte{0xD0, 0x0D, 0xFE, 0xED}):
		return "fit-image"
	case bytes.HasPrefix(d, []byte("hsqs")) || bytes.HasPrefix(d, []byte("sqsh")):
		return "squashfs"
	case bytes.HasPrefix(d, []byte{0x7f, 'E', 'L', 'F'}):
		return "elf"
	case bytes.HasPrefix(d, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(d, []byte("PK")):
		return "zip"
	case bytes.HasPrefix(d, []byte{0xFD, '7', 'z', 'X', 'Z', 0x00}):
		return "xz"
	case bytes.HasPrefix(d, []byte("UBI#")):
		return "ubi"
	case bytes.HasPrefix(d, []byte("MZ")):
		return "pe"
	}
	return "unknown"
}

func shannonEntropy(d []byte) float64 {
	if len(d) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range d {
		counts[b]++
	}
	total := float64(len(d))
	var e float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		e -= p * math.Log2(p)
	}
	return e
}
