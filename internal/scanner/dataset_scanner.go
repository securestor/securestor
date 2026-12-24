package scanner

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/xitongsys/parquet-go-source/local"
	"github.com/xitongsys/parquet-go/reader"
)

// DatasetScanner performs comprehensive security scanning for datasets
// Implements enterprise-grade checks:
// - PII / Sensitive Data Detection
// - Copyright / Toxicity / Harmful Content
// - Schema & Format Validation
// - Data Poisoning Detection
// - Malware & Corruption Detection
type DatasetScanner struct {
	name           string
	supportedTypes []string
}

// NewDatasetScanner creates a new dataset security scanner
func NewDatasetScanner() *DatasetScanner {
	scanner := &DatasetScanner{
		name: "dataset-security",
		supportedTypes: []string{
			"dataset", // Generic dataset type
		},
	}

	return scanner
}

func (s *DatasetScanner) Name() string {
	return s.name
}

func (s *DatasetScanner) SupportedTypes() []string {
	return s.supportedTypes
}

func (s *DatasetScanner) IsAvailable() bool {
	// Always available - uses built-in checks
	return true
}

func (s *DatasetScanner) Supports(artifactType string) bool {
	for _, t := range s.supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *DatasetScanner) Scan(ctx context.Context, artifactPath string, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

// Bounds for one dataset scan.
const (
	datasetMaxArchiveFiles = 50        // data files sampled from an archive
	datasetArchiveSample   = 32 << 20  // bytes of each archived data file sampled
	datasetPIISample       = 8 << 20   // bytes sampled for PII and content checks
	datasetJSONMaxDepth    = 512       // nesting accepted in a JSON document
	datasetMaxEntries      = 1_000_000 // archive entries listed
)

// ScanWithMetadata scans a dataset file, or each data file inside a dataset archive.
//
// The pipeline's temp file has no extension, so the format comes from the content and the
// uploaded file name. Every check reads a bounded sample (rows, bytes or entries), so a scan's
// cost does not grow with the dataset's size. Malware signatures are left to the platform's
// ClamAV pass and secrets to TruffleHog, which run on every artifact.
func (s *DatasetScanner) ScanWithMetadata(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()
	name := originalFilename(metadata)
	if name == "" {
		name = filepath.Base(artifactPath)
	}
	result := &ScanResult{
		ScannerName:     s.name,
		ScannerVersion:  "2.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: []Vulnerability{},
		Metadata:        make(map[string]interface{}),
	}

	format := datasetFormat(artifactPath, name)
	result.Metadata["detected_format"] = format
	if info, err := os.Stat(artifactPath); err == nil {
		result.Metadata["size_bytes"] = info.Size()
	} else {
		return nil, fmt.Errorf("stat dataset: %w", err)
	}

	dir, err := os.MkdirTemp("", "dataset-scan-*")
	if err != nil {
		return nil, fmt.Errorf("prepare dataset scan: %w", err)
	}
	defer os.RemoveAll(dir)
	run := &datasetRun{ctx: ctx, dir: dir}
	for k, v := range s.scanPath(run, artifactPath, name, name, 0) {
		result.Metadata[k] = v
	}
	if run.entries > 0 {
		result.Metadata["files_scanned"] = run.scanned
	}
	if run.containersCapped {
		run.notExamined(name, fmt.Sprintf("Only the first %d nested archives and compressed files were opened.", datasetMaxContainers))
	}
	if run.capped {
		run.notExamined(name, fmt.Sprintf("Only the first %d data files of the archive were scanned.", datasetMaxArchiveFiles))
	}
	result.Vulnerabilities = append(result.Vulnerabilities, run.vulns...)
	if format != "xlsx" {
		result.Vulnerabilities = append(result.Vulnerabilities, pickleFindingsIn(ctx, artifactPath, metadata)...)
	}

	if ctx.Err() != nil {
		result.Metadata[ScanErrorMetadataKey] = "the dataset scan was cut short: " + ctx.Err().Error()
	}
	result.Metadata["requires_quarantine"] = s.requiresQuarantine(result.Vulnerabilities)
	result.Summary = s.calculateSummary(result.Vulnerabilities)
	result.ScanDuration = time.Since(start).Seconds()
	return result, nil
}

// datasetFormat maps the sniffed content format to the dataset scanner's format names.
func datasetFormat(p, name string) string {
	ext := lowerExt(name)
	switch f := sniffFormat(p, name); f {
	case formatZip:
		if ext == ".xlsx" || ext == ".xlsm" {
			return "xlsx"
		}
		return "zip"
	case formatGzip:
		if ext == ".tar.gz" || ext == ".tgz" {
			return "tar.gz"
		}
		if isGzippedTar(p) {
			return "tar.gz"
		}
		return "gz"
	case formatTar:
		return "tar"
	case formatParquet, formatArrow, formatJSON, formatJSONL, formatCSV:
		return f
	case formatText:
		if ext == ".tfrecord" {
			return "tfrecord"
		}
		return "text"
	default:
		if ext == ".tfrecord" {
			return "tfrecord"
		}
		return f
	}
}

func isGzippedTar(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer gz.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(gz, head)
	return n >= 262 && string(head[257:262]) == "ustar"
}

// scanOne runs every check on one data file and names findings after display.
func (s *DatasetScanner) scanOne(ctx context.Context, p, display, fileFormat string) ([]Vulnerability, map[string]interface{}) {
	var vulns []Vulnerability
	meta := map[string]interface{}{}

	vulns = append(vulns, s.basicMalwareChecks(p)...)
	if formatVulns, err := s.validateFormat(p, fileFormat); err != nil {
		meta["format_validation_error"] = err.Error()
	} else {
		vulns = append(vulns, formatVulns...)
	}
	piiVulns, piiDetails := s.detectPII(p, fileFormat)
	vulns = append(vulns, piiVulns...)
	if len(piiDetails) > 0 {
		meta["pii_detected"] = piiDetails
	}
	schemaVulns, schemaInfo := s.validateSchema(p, fileFormat)
	vulns = append(vulns, schemaVulns...)
	if len(schemaInfo) > 0 {
		meta["schema_info"] = schemaInfo
	}
	qualityVulns, qualityMetrics := s.detectDataQualityIssues(p, fileFormat)
	vulns = append(vulns, qualityVulns...)
	if len(qualityMetrics) > 0 {
		meta["quality_metrics"] = qualityMetrics
	}
	if fileFormat == "csv" || fileFormat == "xlsx" {
		vulns = append(vulns, s.detectCSVInjection(p, fileFormat)...)
	}
	if ctx.Err() == nil {
		if contentVulns, err := s.detectHarmfulContent(p, fileFormat); err != nil {
			meta["content_scan_error"] = err.Error()
		} else {
			vulns = append(vulns, contentVulns...)
		}
	}
	for i := range vulns {
		vulns[i].Package = display
	}
	return vulns, meta
}

// scanArchive samples the data files inside a dataset archive and scans each sample.
func (s *DatasetScanner) scanArchive(r *datasetRun, p, name, format string, depth int) {
	handle := func(entryName string, open func() (io.ReadCloser, error)) bool {
		r.entries++
		if r.entries > datasetMaxEntries || r.ctx.Err() != nil {
			return false
		}
		display := name + "!" + entryName
		if !safeEntryPath(entryName) {
			r.vulns = append(r.vulns, Vulnerability{ID: "DATASET-ARCHIVE-001", Severity: "HIGH", Package: display, Title: "Archive entry escapes its directory",
				Description: fmt.Sprintf("Entry %q has an absolute path or '..' segment; extracting the archive can overwrite files elsewhere.", entryName)})
			return true
		}
		nested := isContainerEntry(entryName)
		if !nested && !isDataEntry(entryName) {
			return true
		}
		if !nested && len(r.scanned) >= datasetMaxArchiveFiles {
			r.capped = true
			return true
		}
		if nested && r.containers >= datasetMaxContainers {
			r.containersCapped = true
			return true
		}
		rc, err := open()
		if err != nil {
			return true
		}
		defer rc.Close()
		limit := int64(datasetArchiveSample)
		if nested {
			limit = datasetExpandedMax // an archive is of no use without its end
		}
		sample, more, err := r.spool(rc, limit)
		if sample != "" {
			defer os.Remove(sample)
		}
		if err != nil {
			return true
		}
		if nested && more {
			r.notExamined(display, fmt.Sprintf("The nested archive is larger than %d MiB and was not opened.", datasetExpandedMax>>20))
			return true
		}
		if !nested {
			r.scanned = append(r.scanned, strings.TrimPrefix(display, strings.SplitN(name, "!", 2)[0]+"!"))
		}
		s.scanPath(r, sample, path.Base(entryName), display, depth+1)
		return true
	}

	switch format {
	case "zip":
		zr, err := zip.OpenReader(p)
		if err != nil {
			r.vulns = append(r.vulns, Vulnerability{ID: "ZIP-CORRUPT-001", Severity: "MEDIUM", Package: name, Title: "Corrupted ZIP Archive",
				Description: fmt.Sprintf("ZIP archive is corrupted: %v", err)})
			return
		}
		defer zr.Close()
		if len(zr.File) == 0 {
			r.vulns = append(r.vulns, Vulnerability{ID: "ZIP-EMPTY-001", Severity: "MEDIUM", Package: name, Title: "Empty ZIP Archive",
				Description: "ZIP archive contains no files."})
		}
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			if !handle(zf.Name, zf.Open) {
				break
			}
		}
	default:
		f, err := os.Open(p)
		if err != nil {
			return
		}
		defer f.Close()
		var src io.Reader = f
		if format == "tar.gz" {
			gz, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
			if err != nil {
				r.vulns = append(r.vulns, Vulnerability{ID: "ARCHIVE-CORRUPT-001", Severity: "MEDIUM", Package: name, Title: "Corrupted archive",
					Description: "The compressed archive cannot be read: " + err.Error()})
				return
			}
			defer gz.Close()
			src = gz
		}
		tr := tar.NewReader(src)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				r.vulns = append(r.vulns, Vulnerability{ID: "ARCHIVE-CORRUPT-001", Severity: "MEDIUM", Package: name, Title: "Corrupted archive",
					Description: "The archive cannot be read to the end: " + err.Error()})
				break
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			if !handle(h.Name, func() (io.ReadCloser, error) { return io.NopCloser(tr), nil }) {
				break
			}
		}
	}
}

// isContainerEntry reports whether an archive entry is itself an archive or a compressed file.
func isContainerEntry(n string) bool {
	if strings.HasPrefix(path.Base(n), ".") || strings.HasPrefix(n, "__MACOSX/") {
		return false
	}
	switch path.Ext(strings.ToLower(n)) {
	case ".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".lzma", ".lz4":
		return true
	}
	return false
}

// isDataEntry reports whether an archive entry is a data file worth sampling.
func isDataEntry(n string) bool {
	base := strings.ToLower(filepath.Base(n))
	if strings.HasPrefix(base, ".") || strings.HasPrefix(n, "__MACOSX/") {
		return false
	}
	switch lowerExt(base) {
	case ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".txt", ".parquet", ".xlsx", "":
		return true
	}
	return false
}

// basicMalwareChecks flags executable content in a dataset: script headers and code
// fragments in a sample of the file. Signature-based malware detection is the platform's
// ClamAV pass, which runs on every artifact.
func (s *DatasetScanner) basicMalwareChecks(artifactPath string) []Vulnerability {
	var vulnerabilities []Vulnerability
	head, err := readHead(artifactPath, datasetPIISample)
	if err != nil {
		return vulnerabilities
	}
	contentStr := string(head)
	if strings.HasPrefix(contentStr, "MZ") || strings.HasPrefix(contentStr, "\x7fELF") {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "EXEC-DATASET-002",
			Severity:    "HIGH",
			Title:       "Executable File in Dataset",
			Description: "The dataset file is a Windows or Linux executable, not data.",
		})
	}
	shellPatterns := []string{"#!/bin/bash", "#!/bin/sh", "powershell -", "cmd.exe /c", "__import__(", "subprocess.Popen", "os.system("}
	for _, pattern := range shellPatterns {
		if strings.Contains(contentStr, pattern) {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "EXEC-DATASET-001",
				Severity:    "HIGH",
				Title:       "Executable Code Detected in Dataset",
				Description: fmt.Sprintf("Dataset contains executable code pattern: %s. This is highly suspicious.", pattern),
			})
			break
		}
	}
	return vulnerabilities
}

// readHead returns up to max bytes from the start of the file.
func readHead(p string, max int) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, max)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	return buf[:n], nil
}

// readSpread returns a sample of up to max bytes taken from the start, middle and end of a
// file, cut at line boundaries, so checks see more than the first rows of a large dataset.
func readSpread(p string, max int) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	if size <= int64(max) {
		b, err := io.ReadAll(io.LimitReader(f, int64(max)))
		return string(b), err
	}
	part := int64(max / 3)
	var sb strings.Builder
	for i, off := range []int64{0, size/2 - part/2, size - part} {
		buf := make([]byte, part)
		n, _ := f.ReadAt(buf, off)
		chunk := buf[:n]
		if i > 0 {
			if nl := strings.IndexByte(string(chunk), '\n'); nl >= 0 {
				chunk = chunk[nl+1:]
			}
		}
		if nl := strings.LastIndexByte(string(chunk), '\n'); nl >= 0 && i < 2 {
			chunk = chunk[:nl+1]
		}
		sb.Write(chunk)
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

// validateFormat validates the file format and checks for corruption
func (s *DatasetScanner) validateFormat(artifactPath string, fileFormat string) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	switch fileFormat {
	case "csv":
		vulns, err := s.validateCSV(artifactPath)
		if err != nil {
			return nil, err
		}
		vulnerabilities = append(vulnerabilities, vulns...)

	case "parquet":
		vulns, err := s.validateParquet(artifactPath)
		if err != nil {
			return nil, err
		}
		vulnerabilities = append(vulnerabilities, vulns...)

	case "json", "jsonl":
		vulns, err := s.validateJSON(artifactPath, fileFormat == "jsonl")
		if err != nil {
			return nil, err
		}
		vulnerabilities = append(vulnerabilities, vulns...)

	case "xlsx":
		vulnerabilities = append(vulnerabilities, s.validateExcel(artifactPath)...)

	case "zip", "tar.gz":
		vulns, err := s.validateArchive(artifactPath)
		if err != nil {
			return nil, err
		}
		vulnerabilities = append(vulnerabilities, vulns...)

	case "unknown":
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "FORMAT-UNKNOWN-001",
			Severity:    "HIGH",
			Title:       "Unknown File Format",
			Description: "Dataset file format could not be determined. Unable to validate structure.",
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities, nil
}

// validateCSV validates CSV file structure
func (s *DatasetScanner) validateCSV(artifactPath string) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	file, err := os.Open(artifactPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	reader := newDelimitedReader(file)

	// Read header
	header, err := reader.Read()
	if err == io.EOF {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "CSV-EMPTY-001",
			Severity:    "HIGH",
			Title:       "Empty CSV File",
			Description: "CSV file contains no data.",
			Package:     filepath.Base(artifactPath),
		})
		return vulnerabilities, nil
	}
	if err != nil {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "CSV-CORRUPT-001",
			Severity:    "MEDIUM",
			Title:       "Corrupted CSV File",
			Description: fmt.Sprintf("CSV file is corrupted or malformed: %v", err),
			Package:     filepath.Base(artifactPath),
		})
		return vulnerabilities, nil
	}

	// Check for inconsistent column counts
	rowNum := 1
	expectedCols := len(header)
	inconsistentRows := 0

	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Check for field count mismatch
			if strings.Contains(err.Error(), "wrong number of fields") {
				inconsistentRows++
			}
			continue
		}

		rowNum++
		if len(row) != expectedCols {
			inconsistentRows++
		}

		// Limit rows checked to prevent performance issues
		if rowNum > 10000 {
			break
		}
	}

	if inconsistentRows > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "CSV-INCONSISTENT-001",
			Severity:    "HIGH",
			Title:       "Inconsistent CSV Structure",
			Description: fmt.Sprintf("CSV file has %d rows with inconsistent column counts. Expected %d columns.", inconsistentRows, expectedCols),
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities, nil
}

// validateParquet validates Parquet file structure
func (s *DatasetScanner) validateParquet(artifactPath string) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	// Open parquet file
	fr, err := local.NewLocalFileReader(artifactPath)
	if err != nil {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "PARQUET-CORRUPT-001",
			Severity:    "MEDIUM",
			Title:       "Corrupted Parquet File",
			Description: fmt.Sprintf("Parquet file is corrupted or cannot be opened: %v", err),
			Package:     filepath.Base(artifactPath),
		})
		return vulnerabilities, nil
	}
	defer fr.Close()

	// Create parquet reader
	pr, err := reader.NewParquetReader(fr, nil, 1)
	if err != nil {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "PARQUET-INVALID-001",
			Severity:    "MEDIUM",
			Title:       "Invalid Parquet File",
			Description: fmt.Sprintf("Parquet file has invalid metadata or structure: %v", err),
			Package:     filepath.Base(artifactPath),
		})
		return vulnerabilities, nil
	}
	defer pr.ReadStop()

	// Check if file is empty
	numRows := pr.GetNumRows()
	if numRows == 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "PARQUET-EMPTY-001",
			Severity:    "HIGH",
			Title:       "Empty Parquet File",
			Description: "Parquet file contains no data rows.",
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities, nil
}

// validateJSON validates JSON/JSONL file structure
func (s *DatasetScanner) validateJSON(artifactPath string, isJSONL bool) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	file, err := os.Open(artifactPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	if isJSONL {
		// Validate JSONL (JSON Lines)
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 64<<10), 16<<20) // records longer than 64 KiB are common
		lineNum := 0
		invalidLines := 0

		for scanner.Scan() {
			lineNum++
			line := scanner.Text()

			// Skip empty lines
			if strings.TrimSpace(line) == "" {
				continue
			}

			var data interface{}
			if err := json.Unmarshal([]byte(line), &data); err != nil {
				invalidLines++
			}

			// Limit lines checked
			if lineNum > 10000 {
				break
			}
		}

		if invalidLines > 0 {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "JSONL-INVALID-001",
				Severity:    "HIGH",
				Title:       "Invalid JSONL Format",
				Description: fmt.Sprintf("JSONL file has %d invalid JSON lines out of %d checked.", invalidLines, lineNum),
				Package:     filepath.Base(artifactPath),
			})
		}

		if lineNum == 0 {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "JSONL-EMPTY-001",
				Severity:    "HIGH",
				Title:       "Empty JSONL File",
				Description: "JSONL file contains no data.",
				Package:     filepath.Base(artifactPath),
			})
		}
	} else {
		// Validate JSON token by token: decoding into a value would hold the whole
		// document in memory, and datasets run to gigabytes.
		if err := validateJSONStream(bufio.NewReaderSize(file, 1<<20)); err != nil {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "JSON-INVALID-001",
				Severity:    "MEDIUM",
				Title:       "Invalid JSON Format",
				Description: fmt.Sprintf("JSON file is malformed: %v", err),
				Package:     filepath.Base(artifactPath),
			})
		}
	}

	return vulnerabilities, nil
}

// validateExcel validates Excel file structure
func (s *DatasetScanner) validateExcel(artifactPath string) []Vulnerability {
	var vulnerabilities []Vulnerability

	// Check if file is a valid ZIP (XLSX is ZIP-based)
	zipReader, err := zip.OpenReader(artifactPath)
	if err != nil {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "EXCEL-CORRUPT-001",
			Severity:    "MEDIUM",
			Title:       "Corrupted Excel File",
			Description: fmt.Sprintf("Excel file is corrupted or cannot be opened: %v", err),
			Package:     filepath.Base(artifactPath),
		})
		return vulnerabilities
	}
	defer zipReader.Close()

	// Check for required XLSX structure
	hasWorkbook := false
	for _, file := range zipReader.File {
		if strings.Contains(file.Name, "workbook.xml") {
			hasWorkbook = true
			break
		}
	}

	if !hasWorkbook {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "EXCEL-INVALID-001",
			Severity:    "HIGH",
			Title:       "Invalid Excel Structure",
			Description: "Excel file is missing required workbook structure.",
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities
}

// validateArchive validates ZIP/TAR.GZ archives
func (s *DatasetScanner) validateArchive(artifactPath string) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	ext := strings.ToLower(filepath.Ext(artifactPath))

	if ext == ".zip" {
		zipReader, err := zip.OpenReader(artifactPath)
		if err != nil {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "ZIP-CORRUPT-001",
				Severity:    "CRITICAL",
				Title:       "Corrupted ZIP Archive",
				Description: fmt.Sprintf("ZIP archive is corrupted: %v", err),
				Package:     filepath.Base(artifactPath),
			})
			return vulnerabilities, nil
		}
		defer zipReader.Close()

		// Check for empty archive
		if len(zipReader.File) == 0 {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "ZIP-EMPTY-001",
				Severity:    "MEDIUM",
				Title:       "Empty ZIP Archive",
				Description: "ZIP archive contains no files.",
				Package:     filepath.Base(artifactPath),
			})
		}
	}

	return vulnerabilities, nil
}

// detectPII detects personally identifiable information
func (s *DatasetScanner) detectPII(artifactPath string, fileFormat string) ([]Vulnerability, map[string]interface{}) {
	var vulnerabilities []Vulnerability
	piiDetails := make(map[string]interface{})

	// Sample the start, middle and end of the file: PII in a large dataset is rarely
	// confined to its first rows.
	sampleData, err := readSpread(artifactPath, datasetPIISample)
	if err != nil {
		return vulnerabilities, piiDetails
	}

	detectedPII := make(map[string]int)
	for _, piiType := range piiDetectors {
		count := 0
		for _, m := range piiType.pattern.FindAllString(sampleData, piiMaxMatches) {
			if piiType.valid == nil || piiType.valid(m) {
				count++
			}
		}
		if count < piiType.minCount {
			continue
		}
		detectedPII[piiType.name] = count
		// Findings carry counts only, never the matched values: the scan report must not
		// itself become a copy of the personal data.
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          fmt.Sprintf("PII-%s", strings.ToUpper(strings.ReplaceAll(piiType.name, " ", "-"))),
			Severity:    piiType.severity,
			Title:       fmt.Sprintf("PII Detected: %s", piiType.name),
			Description: fmt.Sprintf("A sample of the dataset contains %d validated instances of %s (category: %s). This may violate privacy regulations (GDPR, HIPAA, CCPA).", count, piiType.name, piiType.category),
			Package:     filepath.Base(artifactPath),
			References: []string{
				"https://gdpr.eu/",
				"https://www.hhs.gov/hipaa/",
				"https://oag.ca.gov/privacy/ccpa",
			},
		})
	}

	if len(detectedPII) > 0 {
		piiDetails["detected_types"] = detectedPII
		piiDetails["requires_masking"] = true
		piiDetails["requires_audit_logging"] = true
	}

	// Check for common PII column names
	if fileFormat == "csv" || fileFormat == "parquet" {
		piiColumnNames := []string{
			"email", "phone", "ssn", "social_security", "credit_card", "cc_number",
			"dob", "date_of_birth", "birthdate", "address", "street", "zip", "postal_code",
			"first_name", "last_name", "full_name", "name", "patient_id", "medical_record",
			"driver_license", "passport", "national_id", "tax_id", "ein",
		}

		headers, err := s.extractHeaders(artifactPath, fileFormat)
		if err == nil {
			suspiciousColumns := []string{}
			for _, header := range headers {
				headerLower := strings.ToLower(header)
				for _, piiCol := range piiColumnNames {
					if strings.Contains(headerLower, piiCol) {
						suspiciousColumns = append(suspiciousColumns, header)
						break
					}
				}
			}

			if len(suspiciousColumns) > 0 {
				piiDetails["suspicious_columns"] = suspiciousColumns

				vulnerabilities = append(vulnerabilities, Vulnerability{
					ID:          "PII-COLUMN-NAMES-001",
					Severity:    "HIGH",
					Title:       "Suspicious PII Column Names",
					Description: fmt.Sprintf("Dataset has %d columns with PII-related names: %s. These columns likely contain sensitive data.", len(suspiciousColumns), strings.Join(suspiciousColumns, ", ")),
					Package:     filepath.Base(artifactPath),
				})
			}
		}
	}

	return vulnerabilities, piiDetails
}

// validateSchema validates dataset schema consistency
func (s *DatasetScanner) validateSchema(artifactPath string, fileFormat string) ([]Vulnerability, map[string]interface{}) {
	var vulnerabilities []Vulnerability
	schemaInfo := make(map[string]interface{})

	if fileFormat == "csv" {
		vulns, info := s.validateCSVSchema(artifactPath)
		vulnerabilities = append(vulnerabilities, vulns...)
		schemaInfo = info
	} else if fileFormat == "parquet" {
		vulns, info := s.validateParquetSchema(artifactPath)
		vulnerabilities = append(vulnerabilities, vulns...)
		schemaInfo = info
	}

	return vulnerabilities, schemaInfo
}

// validateCSVSchema validates CSV schema
func (s *DatasetScanner) validateCSVSchema(artifactPath string) ([]Vulnerability, map[string]interface{}) {
	var vulnerabilities []Vulnerability
	schemaInfo := make(map[string]interface{})

	file, err := os.Open(artifactPath)
	if err != nil {
		return vulnerabilities, schemaInfo
	}
	defer file.Close()

	reader := newDelimitedReader(file)

	// Read header
	header, err := reader.Read()
	if err != nil {
		return vulnerabilities, schemaInfo
	}

	schemaInfo["column_count"] = len(header)
	schemaInfo["columns"] = header

	// Check for duplicate column names
	columnMap := make(map[string]int)
	duplicates := []string{}

	for _, col := range header {
		columnMap[col]++
		if columnMap[col] > 1 {
			duplicates = append(duplicates, col)
		}
	}

	if len(duplicates) > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "SCHEMA-DUPLICATE-COLS-001",
			Severity:    "HIGH",
			Title:       "Duplicate Column Names",
			Description: fmt.Sprintf("CSV has duplicate column names: %s. This will cause data access issues.", strings.Join(duplicates, ", ")),
			Package:     filepath.Base(artifactPath),
		})
	}

	// Check for empty column names
	emptyCount := 0
	for _, col := range header {
		if strings.TrimSpace(col) == "" {
			emptyCount++
		}
	}

	if emptyCount > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "SCHEMA-EMPTY-COLS-001",
			Severity:    "MEDIUM",
			Title:       "Empty Column Names",
			Description: fmt.Sprintf("CSV has %d empty column names. This will cause data access issues.", emptyCount),
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities, schemaInfo
}

// validateParquetSchema validates Parquet schema
func (s *DatasetScanner) validateParquetSchema(artifactPath string) ([]Vulnerability, map[string]interface{}) {
	var vulnerabilities []Vulnerability
	schemaInfo := make(map[string]interface{})

	fr, err := local.NewLocalFileReader(artifactPath)
	if err != nil {
		return vulnerabilities, schemaInfo
	}
	defer fr.Close()

	pr, err := reader.NewParquetReader(fr, nil, 1)
	if err != nil {
		return vulnerabilities, schemaInfo
	}
	defer pr.ReadStop()

	schemaInfo["row_count"] = pr.GetNumRows()

	return vulnerabilities, schemaInfo
}

// detectDataQualityIssues detects data quality and poisoning issues
func (s *DatasetScanner) detectDataQualityIssues(artifactPath string, fileFormat string) ([]Vulnerability, map[string]interface{}) {
	var vulnerabilities []Vulnerability
	qualityMetrics := make(map[string]interface{})

	// Sample data for analysis
	rows, err := s.sampleRowsFromFile(artifactPath, fileFormat, 10000)
	if err != nil || len(rows) == 0 {
		return vulnerabilities, qualityMetrics
	}

	// Calculate quality metrics
	totalRows := len(rows)
	columnCount := len(rows[0])

	// Check for excessive missing values
	missingCounts := make([]int, columnCount)
	for _, row := range rows {
		for i, value := range row {
			if value == "" || value == "null" || value == "NULL" || value == "NA" || value == "N/A" {
				missingCounts[i]++
			}
		}
	}

	highMissingColumns := 0
	for i, count := range missingCounts {
		pct := float64(count) / float64(totalRows) * 100
		if pct > 50 {
			highMissingColumns++
			qualityMetrics[fmt.Sprintf("column_%d_missing_pct", i)] = pct
		}
	}

	if highMissingColumns > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "QUALITY-MISSING-001",
			Severity:    "MEDIUM",
			Title:       "High Missing Value Rate",
			Description: fmt.Sprintf("Dataset has %d columns with >50%% missing values. This indicates poor data quality.", highMissingColumns),
			Package:     filepath.Base(artifactPath),
		})
	}

	// Check for duplicate rows
	uniqueRows := make(map[string]bool)
	duplicates := 0

	for _, row := range rows {
		rowKey := strings.Join(row, "|")
		if uniqueRows[rowKey] {
			duplicates++
		} else {
			uniqueRows[rowKey] = true
		}
	}

	duplicatePct := float64(duplicates) / float64(totalRows) * 100
	qualityMetrics["duplicate_percentage"] = duplicatePct

	if duplicatePct > 10 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "QUALITY-DUPLICATES-001",
			Severity:    "MEDIUM",
			Title:       "High Duplicate Row Rate",
			Description: fmt.Sprintf("Dataset has %.1f%% duplicate rows. This may indicate data quality issues or poisoning.", duplicatePct),
			Package:     filepath.Base(artifactPath),
		})
	}

	// Statistical anomaly detection (outliers)
	outlierResults := s.detectOutliers(rows)
	if outlierResults["outlier_percentage"].(float64) > 20 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "POISONING-OUTLIERS-001",
			Severity:    "HIGH",
			Title:       "Excessive Statistical Outliers",
			Description: fmt.Sprintf("Dataset has %.1f%% statistical outliers. This may indicate data poisoning or corruption.", outlierResults["outlier_percentage"]),
			Package:     filepath.Base(artifactPath),
		})
	}

	for k, v := range outlierResults {
		qualityMetrics[k] = v
	}

	// Check for label distribution issues (if labels detected)
	if labelImbalance, ok := s.detectLabelImbalance(rows); ok {
		qualityMetrics["label_imbalance_ratio"] = labelImbalance
		if labelImbalance >= labelImbalanceAlert {
			vulnerabilities = append(vulnerabilities, Vulnerability{
				ID:          "POISONING-LABEL-IMBALANCE-001",
				Severity:    "MEDIUM",
				Title:       "Severe Label Imbalance",
				Description: fmt.Sprintf("The most common label occurs %.1f times as often as the rarest one. This may indicate a label-flipping attack or poor data collection.", labelImbalance),
				Package:     filepath.Base(artifactPath),
			})
		}
	}

	return vulnerabilities, qualityMetrics
}

// detectCSVInjection detects CSV injection vulnerabilities
func (s *DatasetScanner) detectCSVInjection(artifactPath string, fileFormat string) []Vulnerability {
	var vulnerabilities []Vulnerability

	// Sample rows
	rows, err := s.sampleRowsFromFile(artifactPath, fileFormat, 1000)
	if err != nil {
		return vulnerabilities
	}

	suspiciousCells := 0
	for _, row := range rows {
		for _, cell := range row {
			if isFormulaCell(cell) {
				suspiciousCells++
			}
		}
	}

	if suspiciousCells > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "CSV-INJECTION-001",
			Severity:    "CRITICAL",
			Title:       "CSV Injection Vulnerability",
			Description: fmt.Sprintf("Dataset contains %d cells that a spreadsheet would run as formulas. This can lead to formula injection attacks when opened in Excel.", suspiciousCells),
			Package:     filepath.Base(artifactPath),
			References: []string{
				"https://owasp.org/www-community/attacks/CSV_Injection",
			},
		})
	}

	return vulnerabilities
}

// detectHarmfulContent detects copyright, toxicity, and harmful content
func (s *DatasetScanner) detectHarmfulContent(artifactPath string, fileFormat string) ([]Vulnerability, error) {
	var vulnerabilities []Vulnerability

	// Sample text content
	sampleData, err := readSpread(artifactPath, datasetPIISample)
	if err != nil {
		return vulnerabilities, err
	}

	dataLower := strings.ToLower(sampleData)

	// Copyright indicators
	copyrightKeywords := []string{
		"copyright", "©", "(c)", "all rights reserved",
		"proprietary", "confidential", "trade secret",
	}

	copyrightMatches := 0
	for _, keyword := range copyrightKeywords {
		if strings.Contains(dataLower, keyword) {
			copyrightMatches++
		}
	}

	if copyrightMatches >= 2 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "COPYRIGHT-001",
			Severity:    "HIGH",
			Title:       "Potential Copyright-Protected Content",
			Description: fmt.Sprintf("Dataset contains copyright-related keywords (%d matches). This may be copyrighted or proprietary data.", copyrightMatches),
			Package:     filepath.Base(artifactPath),
		})
	}

	// Hate speech / toxicity keywords (basic detection)
	toxicKeywords := []string{
		"hate", "kill", "murder", "terrorist", "bomb",
		// Note: In production, use proper NLP models
	}

	toxicMatches := 0
	for _, keyword := range toxicKeywords {
		count := strings.Count(dataLower, keyword)
		if count > 10 { // Threshold to avoid false positives
			toxicMatches++
		}
	}

	if toxicMatches > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "TOXIC-CONTENT-001",
			Severity:    "HIGH",
			Title:       "Potentially Toxic or Harmful Content",
			Description: "Dataset may contain toxic, violent, or harmful content. Manual review recommended.",
			Package:     filepath.Base(artifactPath),
		})
	}

	// Adult content indicators (basic)
	adultKeywords := []string{
		"nsfw", "explicit", "adult only", "18+",
	}

	adultMatches := 0
	for _, keyword := range adultKeywords {
		if strings.Contains(dataLower, keyword) {
			adultMatches++
		}
	}

	if adultMatches > 0 {
		vulnerabilities = append(vulnerabilities, Vulnerability{
			ID:          "ADULT-CONTENT-001",
			Severity:    "MEDIUM",
			Title:       "Adult Content Detected",
			Description: "Dataset may contain adult or NSFW content.",
			Package:     filepath.Base(artifactPath),
		})
	}

	return vulnerabilities, nil
}

// requiresQuarantine determines if dataset should be quarantined
func (s *DatasetScanner) requiresQuarantine(vulnerabilities []Vulnerability) bool {
	// Quarantine if any CRITICAL vulnerabilities found
	for _, vuln := range vulnerabilities {
		if vuln.Severity == "CRITICAL" {
			return true
		}
	}

	// Quarantine if multiple HIGH severity issues
	highCount := 0
	for _, vuln := range vulnerabilities {
		if vuln.Severity == "HIGH" {
			highCount++
		}
	}

	return highCount >= 3
}

// Helper functions

func (s *DatasetScanner) sampleRowsFromFile(artifactPath string, fileFormat string, maxRows int) ([][]string, error) {
	var rows [][]string

	if fileFormat == "csv" {
		file, err := os.Open(artifactPath)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		reader := newDelimitedReader(file)

		// Skip header
		_, err = reader.Read()
		if err != nil {
			return nil, err
		}

		for i := 0; i < maxRows; i++ {
			row, err := reader.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				continue
			}
			rows = append(rows, row)
		}
	} else if fileFormat == "jsonl" {
		file, err := os.Open(artifactPath)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		count := 0

		for scanner.Scan() && count < maxRows {
			line := scanner.Text()
			var data map[string]interface{}
			if err := json.Unmarshal([]byte(line), &data); err == nil {
				// Columns in key order: map order is random, and the row is compared
				// across records (duplicates) and read by position (the label column).
				keys := make([]string, 0, len(data))
				for k := range data {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				row := make([]string, 0, len(keys))
				for _, k := range keys {
					row = append(row, fmt.Sprintf("%v", data[k]))
				}
				rows = append(rows, row)
				count++
			}
		}
	}

	return rows, nil
}

func (s *DatasetScanner) extractHeaders(artifactPath string, fileFormat string) ([]string, error) {
	if fileFormat == "csv" {
		file, err := os.Open(artifactPath)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		reader := newDelimitedReader(file)
		headers, err := reader.Read()
		if err != nil {
			return nil, err
		}
		return headers, nil
	}

	return nil, fmt.Errorf("format not supported for header extraction")
}

func (s *DatasetScanner) detectOutliers(rows [][]string) map[string]interface{} {
	results := make(map[string]interface{})

	if len(rows) == 0 {
		results["outlier_percentage"] = 0.0
		return results
	}

	// Simple outlier detection for numeric columns
	numericColumns := make(map[int][]float64)

	for _, row := range rows {
		for i, val := range row {
			// Try to parse as float
			var f float64
			_, err := fmt.Sscanf(val, "%f", &f)
			if err == nil {
				numericColumns[i] = append(numericColumns[i], f)
			}
		}
	}

	totalOutliers := 0
	totalNumericValues := 0

	for _, values := range numericColumns {
		if len(values) < 10 {
			continue
		}

		// Calculate mean and stddev
		sum := 0.0
		for _, v := range values {
			sum += v
		}
		mean := sum / float64(len(values))

		variance := 0.0
		for _, v := range values {
			variance += math.Pow(v-mean, 2)
		}
		stddev := math.Sqrt(variance / float64(len(values)))

		// Count outliers (> 3 standard deviations)
		for _, v := range values {
			totalNumericValues++
			if math.Abs(v-mean) > 3*stddev {
				totalOutliers++
			}
		}
	}

	outlierPct := 0.0
	if totalNumericValues > 0 {
		outlierPct = float64(totalOutliers) / float64(totalNumericValues) * 100
	}

	results["outlier_percentage"] = outlierPct
	results["total_outliers"] = totalOutliers
	results["numeric_columns_analyzed"] = len(numericColumns)

	return results
}

// Label-imbalance bounds. The last column is taken as the label only when it looks like a
// class label: enough labelled rows, and few distinct values relative to the row count (an
// ID, a measurement or free text has nearly as many values as rows).
const (
	labelMinRows        = 50   // labelled rows needed before the distribution means anything
	labelMaxClasses     = 50   // more distinct values than this is not a class label
	labelImbalanceAlert = 20.0 // majority/minority count ratio flagged (minority under ~5%)
)

// detectLabelImbalance returns the ratio of the most to the least frequent value of the
// last column (by convention the label), and false when that column is not a class label.
// A balanced dataset returns 1.
func (s *DatasetScanner) detectLabelImbalance(rows [][]string) (float64, bool) {
	if len(rows) == 0 || len(rows[0]) == 0 {
		return 0, false
	}
	lastColIdx := len(rows[0]) - 1
	labelCounts := make(map[string]int)
	labelled := 0
	for _, row := range rows {
		if len(row) <= lastColIdx {
			continue
		}
		label := strings.TrimSpace(row[lastColIdx])
		if label == "" {
			continue
		}
		labelCounts[label]++
		labelled++
	}

	classes := len(labelCounts)
	maxClasses := labelled / 10
	if maxClasses > labelMaxClasses {
		maxClasses = labelMaxClasses
	}
	if labelled < labelMinRows || classes < 2 || classes > maxClasses {
		return 0, false
	}

	lo, hi := labelled, 0
	for _, n := range labelCounts {
		if n < lo {
			lo = n
		}
		if n > hi {
			hi = n
		}
	}
	return float64(hi) / float64(lo), true
}

func (s *DatasetScanner) calculateSummary(vulnerabilities []Vulnerability) VulnerabilitySummary {
	summary := VulnerabilitySummary{}

	for _, vuln := range vulnerabilities {
		switch vuln.Severity {
		case "CRITICAL":
			summary.Critical++
		case "HIGH":
			summary.High++
		case "MEDIUM":
			summary.Medium++
		case "LOW":
			summary.Low++
		}
		summary.Total++
	}

	return summary
}

// piiMaxMatches bounds the matches examined per detector in one sample.
const piiMaxMatches = 100_000

// piiDetector finds one kind of personal data. valid, when set, rejects pattern matches that
// fail the identifier's own rules (check digits, reserved ranges), and minCount ignores
// isolated matches for kinds that collide with ordinary numbers.
type piiDetector struct {
	name     string
	pattern  *regexp.Regexp
	valid    func(string) bool
	minCount int
	severity string
	category string
}

var piiDetectors = []piiDetector{
	{name: "Email Address", pattern: regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b`), minCount: 1, severity: "HIGH", category: "contact"},
	{name: "Phone Number", pattern: regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}\b|\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}\b`), minCount: 3, severity: "HIGH", category: "contact"},
	{name: "Social Security Number", pattern: regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), valid: validSSN, minCount: 1, severity: "CRITICAL", category: "government_id"},
	{name: "Credit Card Number", pattern: regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`), valid: validCard, minCount: 1, severity: "CRITICAL", category: "financial"},
	{name: "IBAN", pattern: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`), valid: validIBAN, minCount: 1, severity: "CRITICAL", category: "financial"},
	{name: "IPv4 Address", pattern: regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`), valid: validPublicIPv4, minCount: 3, severity: "MEDIUM", category: "network"},
	{name: "Date of Birth", pattern: regexp.MustCompile(`(?i)\b(?:dob|date of birth|birth ?date|born)\b[\s:="',]*\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}`), minCount: 1, severity: "HIGH", category: "personal"},
	{name: "Medical Record Number", pattern: regexp.MustCompile(`(?i)\b(?:MRN|medical\s*record(?:\s*number)?)[\s:#="',]*[A-Z0-9-]{6,}\b`), minCount: 1, severity: "CRITICAL", category: "health"},
	{name: "Health Insurance Number", pattern: regexp.MustCompile(`(?i)\b(?:health\s*insurance|insurance\s*(?:id|number|no)|member\s*id|medicare|medicaid)[\s:#="',]*[A-Z0-9-]{8,}\b`), minCount: 1, severity: "CRITICAL", category: "health"},
	{name: "Driver License", pattern: regexp.MustCompile(`(?i)\b(?:driver'?s?\s*licen[cs]e|DL\s*(?:no|number|#))[\s:#="',]*[A-Z0-9-]{6,}\b`), minCount: 1, severity: "HIGH", category: "government_id"},
	{name: "Passport Number", pattern: regexp.MustCompile(`(?i)\bpassport(?:\s*(?:no|number|#))?[\s:#="',]*[A-Z0-9]{6,9}\b`), minCount: 1, severity: "CRITICAL", category: "government_id"},
}

// validSSN applies the SSA's rules: no 000, 666 or 9xx area, no 00 group, no 0000 serial.
func validSSN(s string) bool {
	area, group, serial := s[0:3], s[4:6], s[7:11]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

// validCard checks a 13-19 digit number with the Luhn algorithm and a known issuer prefix.
func validCard(s string) bool {
	digits := make([]byte, 0, 19)
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits = append(digits, s[i]-'0')
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	switch digits[0] {
	case 3, 4, 5, 6: // Amex/Diners/JCB, Visa, Mastercard, Discover/UnionPay
	case 2:
		if len(digits) != 16 { // Mastercard 2-series
			return false
		}
	default:
		return false
	}
	sum, alt := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i])
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// validIBAN checks an IBAN's ISO 13616 mod-97 check digits.
func validIBAN(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	r := s[4:] + s[:4]
	rem := 0
	for _, c := range r {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			v := int(c-'A') + 10
			rem = (rem*100 + v) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// validPublicIPv4 accepts dotted quads with octets <= 255 that are not version-like
// (all small numbers) or private, loopback or link-local addresses.
func validPublicIPv4(s string) bool {
	var o [4]int
	if n, err := fmt.Sscanf(s, "%d.%d.%d.%d", &o[0], &o[1], &o[2], &o[3]); n != 4 || err != nil {
		return false
	}
	for _, v := range o {
		if v > 255 {
			return false
		}
	}
	switch {
	case o[0] == 0, o[0] == 10, o[0] == 127, o[0] >= 224,
		o[0] == 169 && o[1] == 254, o[0] == 172 && o[1] >= 16 && o[1] <= 31, o[0] == 192 && o[1] == 168:
		return false
	case o[0] < 10 && o[1] < 10 && o[2] < 10: // 1.2.3.4-style version numbers
		return false
	}
	return true
}

// validateJSONStream checks that r holds one well-formed JSON document, reading it token by
// token so memory stays constant whatever the document's size.
func validateJSONStream(r io.Reader) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if depth != 0 {
				return fmt.Errorf("document ends inside a nested value")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > datasetJSONMaxDepth {
					return fmt.Errorf("nesting deeper than %d levels", datasetJSONMaxDepth)
				}
			default:
				depth--
			}
		}
	}
}
