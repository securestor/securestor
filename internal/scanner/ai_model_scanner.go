package scanner

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// AIModelScanner checks machine-learning model files for the ways a model can attack the
// machine that loads it, and for license terms that restrict its use.
//
// Everything is static: the scanner never loads a model with an ML framework (that would
// run the very payloads it looks for). It reads only the parts of a file that carry code or
// metadata (pickle opcode streams, archive directories, headers, configs) and skips tensor
// data, so its cost depends on the number of entries, not on the size of the weights.
//
// What it covers:
//   - pickle opcode analysis of raw pickles, joblib files, PyTorch checkpoints (data.pkl in
//     the zip), NumPy object arrays and .npz members, flagging imports that run code;
//   - Keras: Lambda layers and non-Keras modules in .keras configs and HDF5 model configs;
//   - safetensors and GGUF header validation (offsets inside the file, sane sizes);
//   - ONNX external-data paths that escape the model directory;
//   - archives (zip, tar, tar.gz) of model repositories, entry by entry, without extraction;
//   - model-card and LICENSE terms (non-commercial, research-only, copyleft).
//
// Malware signatures and secrets are left to the ClamAV pass and TruffleHog, which run on
// every artifact; archive bombs are refused before scanning (service.ArchiveCheck).
type AIModelScanner struct {
	name           string
	supportedTypes []string
}

// Bounds for one scan.
const (
	modelMaxEntries      = 100_000   // archive entries examined
	modelMaxEntryRead    = 64 << 20  // bytes read from a config, card or license entry
	modelMaxPickleEntry  = 4 << 30   // a pickle entry larger than this is analysed up to pickleMaxBytes
	modelMaxDepth        = 5         // archives and compressed files nested in each other
	modelMaxFindings     = 200       // findings reported (the rest are summarised)
	safetensorsMaxHeader = 100 << 20 // safetensors header length accepted
	modelHDF5ConfigScan  = 64 << 20  // bytes of an HDF5 file searched for the Keras config
)

// NewAIModelScanner creates the AI model scanner.
func NewAIModelScanner() *AIModelScanner {
	return &AIModelScanner{
		name: "ai-model-security",
		supportedTypes: []string{
			"model", "pytorch", "onnx", "tensorflow", "keras", "scikit-learn", "xgboost", "lightgbm",
		},
	}
}

func (s *AIModelScanner) Name() string             { return s.name }
func (s *AIModelScanner) SupportedTypes() []string { return s.supportedTypes }
func (s *AIModelScanner) IsAvailable() bool        { return true }

func (s *AIModelScanner) Supports(artifactType string) bool {
	for _, t := range s.supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *AIModelScanner) Scan(ctx context.Context, artifactPath, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

// modelScan collects one scan's findings and inventory.
type modelScan struct {
	depth    int // archives and compressed files currently open inside each other
	ctx      context.Context
	vulns    []Vulnerability
	dropped  int
	files    map[string]int // format -> count
	licenses map[string]bool
	entries  int
	notes    []string
}

func (m *modelScan) add(v ...Vulnerability) {
	for _, x := range v {
		if len(m.vulns) >= modelMaxFindings {
			m.dropped++
			continue
		}
		m.vulns = append(m.vulns, x)
	}
}

func (m *modelScan) saw(format string) { m.files[format]++ }

func (s *AIModelScanner) ScanWithMetadata(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()
	name := originalFilename(metadata)
	if name == "" {
		name = path.Base(artifactPath)
	}
	m := &modelScan{ctx: ctx, files: map[string]int{}, licenses: map[string]bool{}}

	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open model: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat model: %w", err)
	}

	format := sniffFormat(artifactPath, name)
	switch format {
	case formatZip:
		s.scanZip(m, f, info.Size(), name)
	case formatTar:
		s.scanTar(m, f, name)
	case formatGzip, formatZlib, formatBzip2, formatXZ, formatLZMA, formatLZ4, formatZstd:
		s.scanCompressed(m, f, format, name)
	default:
		s.scanFile(m, f, info.Size(), name, format)
	}

	if len(m.licenses) == 0 && m.entries > 1 {
		m.add(Vulnerability{ID: "LICENSE-UNKNOWN-001", Severity: "LOW", Package: name, Title: "No model license found",
			Description: "The model repository has no LICENSE file or model card license. Its terms of use cannot be verified."})
	}
	if m.dropped > 0 {
		m.notes = append(m.notes, fmt.Sprintf("%d further findings were not listed", m.dropped))
	}

	lic := make([]string, 0, len(m.licenses))
	for l := range m.licenses {
		lic = append(lic, l)
	}
	sort.Strings(lic)
	res := &ScanResult{
		ScannerName:     s.name,
		ScannerVersion:  "2.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: m.vulns,
		Metadata: map[string]interface{}{
			"detected_format": format,
			"model_files":     m.files,
			"licenses":        lic,
			"entries":         m.entries,
		},
	}
	if res.Vulnerabilities == nil {
		res.Vulnerabilities = []Vulnerability{}
	}
	if len(m.notes) > 0 {
		res.Metadata["notes"] = m.notes
	}
	if ctx.Err() != nil {
		res.Metadata[ScanErrorMetadataKey] = "the model scan was cut short: " + ctx.Err().Error()
	}
	res.Summary = calculateSummary(res.Vulnerabilities)
	res.ScanDuration = time.Since(start).Seconds()
	return res, nil
}

// enter counts one level of nesting; it refuses containers nested deeper than a real model's.
func (m *modelScan) enter(name string) bool {
	if m.depth >= modelMaxDepth {
		m.add(Vulnerability{ID: "MODEL-ARCHIVE-003", Severity: "MEDIUM", Package: name, Title: "Archive nested too deeply",
			Description: fmt.Sprintf("Archives and compressed files are nested more than %d levels deep; the content below that was not examined.", modelMaxDepth)})
		return false
	}
	m.depth++
	return true
}

// scanCompressed examines what a compressed file holds: a tar is a model repository, anything
// else (a joblib or gzipped file) is examined as one file.
func (s *AIModelScanner) scanCompressed(m *modelScan, r io.Reader, format, name string) {
	if !m.enter(name) {
		return
	}
	defer func() { m.depth-- }()
	corrupt := func(err error) {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: name, Title: "Corrupt compressed model",
			Description: fmt.Sprintf("The file is %s-compressed but cannot be decompressed: %v", format, err)})
	}
	dz, err := decompressor(format, r)
	if err != nil {
		corrupt(err)
		return
	}
	br := bufio.NewReaderSize(dz, 1<<20)
	head, err := br.Peek(512)
	if len(head) == 0 && err != nil && err != io.EOF {
		corrupt(err)
		return
	}
	if len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")) {
		s.scanTar(m, br, name)
		return
	}
	for _, ext := range []string{".gz", ".bz2", ".xz", ".lzma", ".lz4", ".zst"} {
		name = strings.TrimSuffix(name, ext)
	}
	s.scanStream(m, br, -1, name)
}

// scanFile examines a single (non-archive) model file with random access.
func (s *AIModelScanner) scanFile(m *modelScan, f *os.File, size int64, name, format string) {
	m.entries++
	switch format {
	case formatPickle:
		m.saw("pickle")
		m.add(pickleFindings(analyzePickle(f), name, pickleContainer(name))...)
	case formatNumpy:
		m.saw("numpy")
		s.checkNumpy(m, f, name)
	case formatSafetensors:
		m.saw("safetensors")
		s.checkSafetensors(m, f, size, name)
	case formatGGUF:
		m.saw("gguf")
		s.checkGGUF(m, f, size, name)
	case formatHDF5:
		m.saw("hdf5")
		s.checkHDF5(m, io.LimitReader(f, modelHDF5ConfigScan), name)
	case formatONNX:
		m.saw("onnx")
		s.checkONNX(m, f, name)
	case formatTFLite:
		m.saw("tflite")
	default:
		m.saw(format)
		s.checkByName(m, f, name)
	}
}

// scanStream examines a single file available only as a stream (inside tar or gzip).
func (s *AIModelScanner) scanStream(m *modelScan, r io.Reader, size int64, name string) {
	m.entries++
	br := bufio.NewReaderSize(r, 1<<20)
	head, _ := br.Peek(sniffHeadSize)
	format := sniffBytes(head, size, name)
	switch format {
	case formatPickle:
		m.saw("pickle")
		m.add(pickleFindings(analyzePickle(br), name, pickleContainer(name))...)
	case formatNumpy:
		m.saw("numpy")
		s.checkNumpy(m, br, name)
	case formatSafetensors:
		m.saw("safetensors")
		s.checkSafetensorsHeader(m, br, size, name)
	case formatGGUF:
		m.saw("gguf")
		s.checkGGUFHeader(m, br, size, name)
	case formatHDF5:
		m.saw("hdf5")
		s.checkHDF5(m, io.LimitReader(br, modelHDF5ConfigScan), name)
	case formatONNX:
		m.saw("onnx")
		s.checkONNX(m, br, name)
	case formatZip:
		// A zip inside a tar (for example a PyTorch checkpoint in a repository tarball) needs
		// random access: spool it to a temp file within the entry bound.
		s.scanNestedZip(m, br, size, name)
	case formatTar:
		if m.enter(name) {
			m.entries-- // the archive's own entries are counted instead
			s.scanTar(m, br, name)
			m.depth--
		}
	case formatGzip, formatZlib, formatBzip2, formatXZ, formatLZMA, formatLZ4, formatZstd:
		m.entries--
		s.scanCompressed(m, br, format, name)
	default:
		m.saw(format)
		s.checkByName(m, br, name)
	}
}

// checkByName handles text entries identified by name: configs, model cards and licenses.
func (s *AIModelScanner) checkByName(m *modelScan, r io.Reader, name string) {
	base := strings.ToLower(entryBase(name))
	switch {
	case isLicenseFile(base) || base == "readme.md" || base == "model_card.md" || base == "modelcard.md":
		data, _ := io.ReadAll(io.LimitReader(r, modelMaxEntryRead))
		s.checkLicenseText(m, string(data), name, base)
	case base == "oci-config.json":
		data, _ := io.ReadAll(io.LimitReader(r, modelMaxEntryRead))
		s.checkDeclaredLicenses(m, data, name)
	case base == "config.json" || strings.HasSuffix(base, "_config.json") || base == "model.json":
		data, _ := io.ReadAll(io.LimitReader(r, modelMaxEntryRead))
		s.checkKerasConfig(m, data, name)
	}
}

// checkDeclaredLicenses reads the licenses in the config of an OCI model (ModelPack or KitOps).
func (s *AIModelScanner) checkDeclaredLicenses(m *modelScan, config []byte, name string) {
	var c struct {
		Descriptor struct{ Licenses []string }
		Package    struct{ License string }
	}
	if json.Unmarshal(config, &c) != nil {
		return
	}
	for _, l := range append(c.Descriptor.Licenses, c.Package.License) {
		if strings.TrimSpace(l) != "" {
			s.checkLicenseText(m, l, name, "license")
		}
	}
}

// entryBase returns the file name of a display path such as "repo.zip!dir/README.md".
func entryBase(name string) string {
	if i := strings.LastIndexByte(name, '!'); i >= 0 {
		name = name[i+1:]
	}
	return path.Base(name)
}

func isLicenseFile(base string) bool {
	return strings.HasPrefix(base, "license") || strings.HasPrefix(base, "licence") || strings.HasPrefix(base, "copying")
}

// pickleContainer names the kind of pickle for findings.
func pickleContainer(name string) string {
	switch lowerExt(entryBase(name)) {
	case ".joblib":
		return "joblib file"
	case ".pt", ".pth", ".ckpt", ".bin":
		return "PyTorch checkpoint"
	case ".npy":
		return "NumPy object array"
	default:
		return "pickle"
	}
}

// scanZip walks a zip: a PyTorch checkpoint, a .keras/.npz file or a zipped model repository.
func (s *AIModelScanner) scanZip(m *modelScan, ra io.ReaderAt, size int64, name string) {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: name, Title: "Corrupt model archive",
			Description: "The file is a zip archive (as PyTorch, Keras and NumPy archives are) but its directory cannot be read: " + err.Error()})
		return
	}
	torch := isTorchZip(zr)
	if torch {
		m.saw("pytorch")
	}
	for _, zf := range zr.File {
		if m.ctx.Err() != nil {
			return
		}
		if m.entries >= modelMaxEntries {
			m.notes = append(m.notes, fmt.Sprintf("only the first %d archive entries were examined", modelMaxEntries))
			return
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		entry := name + "!" + zf.Name
		if !safeEntryPath(zf.Name) {
			m.add(Vulnerability{ID: "MODEL-ARCHIVE-001", Severity: "HIGH", Package: entry, Title: "Archive entry escapes its directory",
				Description: fmt.Sprintf("Entry %q has an absolute path or '..' segment; extracting the archive can overwrite files elsewhere (zip slip).", zf.Name)})
			continue
		}
		s.scanZipEntry(m, zf, entry, torch)
	}
}

// isTorchZip reports whether a zip is a PyTorch checkpoint (torch.save's zip format).
func isTorchZip(zr *zip.Reader) bool {
	for _, f := range zr.File {
		if path.Base(f.Name) == "data.pkl" || strings.HasSuffix(f.Name, "/version") && strings.Count(f.Name, "/") == 1 {
			return true
		}
	}
	return false
}

func (s *AIModelScanner) scanZipEntry(m *modelScan, zf *zip.File, entry string, torch bool) {
	base := strings.ToLower(path.Base(zf.Name))
	// Tensor payloads in a PyTorch checkpoint (data/0, data/1, ...) are raw bytes: skip them.
	if torch && strings.Contains(zf.Name, "/data/") && !strings.HasSuffix(base, ".pkl") {
		return
	}
	rc, err := zf.Open()
	if err != nil {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: entry, Title: "Unreadable archive entry",
			Description: "The entry cannot be read: " + err.Error()})
		return
	}
	defer rc.Close()
	if torch && strings.HasSuffix(base, ".pkl") {
		m.entries++
		m.add(pickleFindings(analyzePickle(rc), entry, "PyTorch checkpoint")...)
		return
	}
	if strings.HasSuffix(base, ".npy") {
		m.entries++
		m.saw("numpy")
		s.checkNumpy(m, rc, entry)
		return
	}
	if base == "config.json" && strings.HasSuffix(strings.ToLower(entry), ".keras!config.json") {
		m.entries++
		m.saw("keras")
		data, _ := io.ReadAll(io.LimitReader(rc, modelMaxEntryRead))
		s.checkKerasConfig(m, data, entry)
		return
	}
	// scanStream reads only headers, configs and pickles from an entry, so large tensor
	// files cost nothing beyond their header.
	s.scanStream(m, rc, int64(zf.UncompressedSize64), entry)
}

// scanTar walks a tar stream (a model repository) entry by entry.
func (s *AIModelScanner) scanTar(m *modelScan, r io.Reader, name string) {
	tr := tar.NewReader(r)
	for {
		if m.ctx.Err() != nil {
			return
		}
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: name, Title: "Corrupt model archive",
				Description: "The tar archive cannot be read to the end: " + err.Error()})
			return
		}
		if m.entries >= modelMaxEntries {
			m.notes = append(m.notes, fmt.Sprintf("only the first %d archive entries were examined", modelMaxEntries))
			return
		}
		entry := name + "!" + h.Name
		switch h.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			if !safeEntryPath(h.Linkname) || path.IsAbs(h.Linkname) {
				m.add(Vulnerability{ID: "MODEL-ARCHIVE-002", Severity: "HIGH", Package: entry, Title: "Archive link points outside the archive",
					Description: fmt.Sprintf("Entry %q links to %q; extracting it can expose or overwrite files outside the model directory.", h.Name, h.Linkname)})
			}
			continue
		case tar.TypeReg:
		default:
			continue
		}
		if !safeEntryPath(h.Name) {
			m.add(Vulnerability{ID: "MODEL-ARCHIVE-001", Severity: "HIGH", Package: entry, Title: "Archive entry escapes its directory",
				Description: fmt.Sprintf("Entry %q has an absolute path or '..' segment; extracting the archive can overwrite files elsewhere.", h.Name)})
			continue
		}
		if h.Size > modelMaxPickleEntry && !strings.HasSuffix(strings.ToLower(h.Name), ".safetensors") && !strings.HasSuffix(strings.ToLower(h.Name), ".gguf") {
			m.entries++
			m.saw("large-entry")
			continue
		}
		s.scanStream(m, tr, h.Size, entry)
	}
}

// scanNestedZip spools a zip found inside a stream to a temp file and walks it.
func (s *AIModelScanner) scanNestedZip(m *modelScan, r io.Reader, size int64, name string) {
	if size > modelMaxPickleEntry {
		m.saw("large-entry")
		return
	}
	if !m.enter(name) {
		return
	}
	defer func() { m.depth-- }()
	tmp, err := os.CreateTemp("", "model-entry-*")
	if err != nil {
		m.notes = append(m.notes, "nested archive "+name+" not examined: "+err.Error())
		return
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(r, modelMaxPickleEntry))
	if err != nil {
		m.notes = append(m.notes, "nested archive "+name+" not examined: "+err.Error())
		return
	}
	m.entries-- // the zip's own entries are counted instead
	s.scanZip(m, tmp, n, name)
}

// safeEntryPath rejects absolute paths, drive letters and '..' segments.
func safeEntryPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || (len(p) > 1 && p[1] == ':') {
		return false
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return false
		}
	}
	return true
}

// checkNumpy reads a .npy header; an object array ('|O') is a pickle after the header.
func (s *AIModelScanner) checkNumpy(m *modelScan, r io.Reader, name string) {
	br := bufio.NewReader(r)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(br, magic); err != nil || !bytes.Equal(magic[:6], []byte("\x93NUMPY")) {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: name, Title: "Invalid NumPy array",
			Description: "The file is named as a NumPy array but has no valid .npy header."})
		return
	}
	var hlen int
	if magic[6] == 1 {
		b := make([]byte, 2)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		hlen = int(binary.LittleEndian.Uint16(b))
	} else {
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		hlen = int(binary.LittleEndian.Uint32(b))
	}
	if hlen > 1<<20 {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-001", Severity: "MEDIUM", Package: name, Title: "Invalid NumPy array",
			Description: fmt.Sprintf("The .npy header claims %d bytes, far more than any real array header.", hlen)})
		return
	}
	header := make([]byte, hlen)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	if bytes.Contains(header, []byte("'descr': '|O'")) || bytes.Contains(header, []byte(`'descr': "|O"`)) || bytes.Contains(header, []byte("'descr': 'O'")) {
		m.add(pickleFindings(analyzePickle(br), name, "NumPy object array")...)
	}
}

// checkSafetensors validates a safetensors header against the file size.
func (s *AIModelScanner) checkSafetensors(m *modelScan, f *os.File, size int64, name string) {
	s.checkSafetensorsHeader(m, f, size, name)
}

func (s *AIModelScanner) checkSafetensorsHeader(m *modelScan, r io.Reader, size int64, name string) {
	bad := func(why string) {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-002", Severity: "HIGH", Package: name, Title: "Invalid safetensors header",
			Description: "The safetensors header is invalid: " + why + ". Malformed headers have crashed or exploited loaders; do not load this file."})
	}
	lb := make([]byte, 8)
	if _, err := io.ReadFull(r, lb); err != nil {
		bad("file too short")
		return
	}
	n := binary.LittleEndian.Uint64(lb)
	if n > safetensorsMaxHeader || (size > 0 && int64(n)+8 > size) {
		bad(fmt.Sprintf("header length %d does not fit in the file", n))
		return
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(r, hb); err != nil {
		bad("header truncated")
		return
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(hb, &header); err != nil {
		bad("header is not a JSON object")
		return
	}
	dataLen := int64(-1)
	if size > 0 {
		dataLen = size - 8 - int64(n)
	}
	type span struct {
		from, to int64
		name     string
	}
	var spans []span
	for k, raw := range header {
		if k == "__metadata__" {
			continue
		}
		var t struct {
			Dtype   string  `json:"dtype"`
			Shape   []int64 `json:"shape"`
			Offsets []int64 `json:"data_offsets"`
		}
		if err := json.Unmarshal(raw, &t); err != nil || len(t.Offsets) != 2 {
			bad(fmt.Sprintf("tensor %q has no valid data_offsets", k))
			return
		}
		if t.Offsets[0] < 0 || t.Offsets[1] < t.Offsets[0] || (dataLen >= 0 && t.Offsets[1] > dataLen) {
			bad(fmt.Sprintf("tensor %q points outside the file (%d-%d)", k, t.Offsets[0], t.Offsets[1]))
			return
		}
		if bits, known := safetensorsBits[t.Dtype]; known {
			want, ok := tensorBytes(bits, 8, t.Shape)
			if !ok || want != uint64(t.Offsets[1]-t.Offsets[0]) {
				bad(fmt.Sprintf("tensor %q has %d bytes, which does not fit its shape %v of %s", k, t.Offsets[1]-t.Offsets[0], t.Shape, t.Dtype))
				return
			}
		}
		spans = append(spans, span{t.Offsets[0], t.Offsets[1], k})
	}
	// The format allows neither overlaps nor gaps: tensors fill the data exactly
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].from != spans[j].from {
			return spans[i].from < spans[j].from
		}
		return spans[i].to < spans[j].to
	})
	end := int64(0)
	for _, t := range spans {
		if t.from < end {
			bad(fmt.Sprintf("tensor %q overlaps another tensor", t.name))
			return
		}
		if t.from > end {
			bad(fmt.Sprintf("%d bytes before tensor %q belong to no tensor", t.from-end, t.name))
			return
		}
		end = t.to
	}
	if dataLen >= 0 && end != dataLen {
		bad(fmt.Sprintf("%d bytes after the last tensor belong to no tensor", dataLen-end))
	}
}

// checkGGUF validates a GGUF header (version and counts).
func (s *AIModelScanner) checkGGUF(m *modelScan, f *os.File, size int64, name string) {
	s.checkGGUFHeader(m, f, size, name)
}

var (
	kerasLambdaPattern = regexp.MustCompile(`"class_name"\s*:\s*"Lambda"`)
	kerasModulePattern = regexp.MustCompile(`"module"\s*:\s*"([^"]+)"`)
)

// checkHDF5 searches an HDF5 file's leading bytes for the Keras model_config attribute.
func (s *AIModelScanner) checkHDF5(m *modelScan, r io.Reader, name string) {
	data, _ := io.ReadAll(r)
	if !bytes.Contains(data, []byte(`"class_name"`)) {
		return
	}
	m.saw("keras")
	s.checkKerasConfig(m, data, name)
}

// checkKerasConfig flags Lambda layers (serialized Python bytecode run at load time) and
// layers from modules outside Keras/TensorFlow (custom code imported at load time).
func (s *AIModelScanner) checkKerasConfig(m *modelScan, data []byte, name string) {
	if kerasLambdaPattern.Match(data) {
		m.add(Vulnerability{ID: "KERAS-LAMBDA-001", Severity: "CRITICAL", Package: name, Title: "Keras Lambda layer runs code when loaded",
			Description: "The Keras model contains a Lambda layer, which stores Python bytecode that runs when the model is loaded without safe_mode (CVE-2024-3660). Do not load it outside a sandbox.",
			References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-3660"}})
	}
	var custom []string
	seen := map[string]bool{}
	for _, mm := range kerasModulePattern.FindAllSubmatch(data, -1) {
		mod := string(mm[1])
		if strings.HasPrefix(mod, "keras") || strings.HasPrefix(mod, "tensorflow") || strings.HasPrefix(mod, "tf_keras") || seen[mod] {
			continue
		}
		seen[mod] = true
		custom = append(custom, mod)
	}
	if len(custom) > 0 {
		sort.Strings(custom)
		sev := "MEDIUM"
		for _, c := range custom {
			root := strings.SplitN(c, ".", 2)[0]
			if dangerousPickleModules[root] || c == "builtins" {
				sev = "CRITICAL"
			}
		}
		m.add(Vulnerability{ID: "KERAS-MODULE-001", Severity: sev, Package: name, Title: "Keras model imports custom modules",
			Description: "The model config references modules outside Keras, imported when the model is loaded: " + joinLimited(custom, 12) + "."})
	}
}

// onnxLocationKey is the protobuf encoding of StringStringEntryProto{key: "location"}
// followed by the tag of its value field.
var onnxLocationKey = []byte("\x0a\x08location\x12")

// onnxLocations returns the external-data locations encoded in buf.
func onnxLocations(buf []byte) []string {
	var out []string
	for i := 0; ; {
		j := bytes.Index(buf[i:], onnxLocationKey)
		if j < 0 {
			return out
		}
		k := i + j + len(onnxLocationKey)
		n, w := binary.Uvarint(buf[k:])
		if w > 0 && n > 0 && n <= 4096 && k+w+int(n) <= len(buf) {
			out = append(out, string(buf[k+w:k+w+int(n)]))
		}
		i = k
	}
}

// checkONNX looks for external-data locations that escape the model directory. ONNX is
// protobuf; external data entries are key/value pairs with the key "location".
func (s *AIModelScanner) checkONNX(m *modelScan, r io.Reader, name string) {
	br := bufio.NewReaderSize(r, 1<<20)
	window := make([]byte, 0, 2<<20)
	var read int64
	const limit = 256 << 20 // graph protos are small; initializer data follows them
	seen := map[string]bool{}
	for read < limit {
		buf := make([]byte, 1<<20)
		n, err := br.Read(buf)
		read += int64(n)
		window = append(window, buf[:n]...)
		for _, loc := range onnxLocations(window) {
			if seen[loc] {
				continue
			}
			seen[loc] = true
			if !safeEntryPath(loc) {
				m.add(Vulnerability{ID: "ONNX-EXTDATA-001", Severity: "HIGH", Package: name, Title: "ONNX external data path escapes the model directory",
					Description: fmt.Sprintf("A tensor's external data location is %q. Loading the model reads that file from the host (path traversal, CVE-2024-5187 class).", loc),
					References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-5187"}})
			}
		}
		if len(window) > 1<<20 {
			window = append(window[:0], window[len(window)-4096:]...)
		}
		if err != nil {
			return
		}
	}
}

var (
	modelCardLicense = regexp.MustCompile(`(?mi)^license:\s*["']?([A-Za-z0-9.\-+_ ]+)["']?\s*$`)
	ncPattern        = regexp.MustCompile(`(?i)\b(non[- ]?commercial|cc[- ]by[- ]nc|research (use )?only|not for commercial)`)
	gplPattern       = regexp.MustCompile(`(?i)\b(GNU (Affero )?General Public License|\bA?GPL-?[23])`)
	llamaPattern     = regexp.MustCompile(`(?i)(llama \d+(\.\d+)? community license|acceptable use policy)`)
	openrailPattern  = regexp.MustCompile(`(?i)\b(open ?rail|responsible ai license)`)
)

// checkLicenseText records a model's license from a LICENSE file or model card and flags
// terms that restrict use.
func (s *AIModelScanner) checkLicenseText(m *modelScan, text, name, base string) {
	if !isLicenseFile(base) {
		mm := modelCardLicense.FindStringSubmatch(text)
		if mm == nil {
			return
		}
		text = mm[1]
	}
	lic := identifyLicense(text)
	m.licenses[lic] = true
	switch {
	case ncPattern.MatchString(text) || strings.Contains(strings.ToLower(lic), "-nc"):
		m.add(Vulnerability{ID: "LICENSE-NC-001", Severity: "HIGH", Package: name, Title: "Model license forbids commercial use",
			Description: fmt.Sprintf("The model is licensed %s, which restricts it to non-commercial or research use.", lic)})
	case gplPattern.MatchString(text) || strings.Contains(strings.ToLower(lic), "gpl"):
		m.add(Vulnerability{ID: "LICENSE-GPL-001", Severity: "MEDIUM", Package: name, Title: "Copyleft model license",
			Description: fmt.Sprintf("The model is licensed %s; distributing it, or software that embeds it, carries copyleft obligations.", lic)})
	case llamaPattern.MatchString(text) || openrailPattern.MatchString(text):
		m.add(Vulnerability{ID: "LICENSE-USE-001", Severity: "LOW", Package: name, Title: "Model license carries use restrictions",
			Description: fmt.Sprintf("The model is licensed %s, which attaches an acceptable-use policy or user thresholds to its use. Confirm your use complies.", lic)})
	}
}

func identifyLicense(text string) string {
	t := strings.TrimSpace(text)
	if len(t) <= 64 && !strings.Contains(t, "\n") {
		return t // a model card identifier such as apache-2.0 or cc-by-nc-4.0
	}
	l := strings.ToLower(t)
	for _, c := range []struct{ needle, id string }{
		{"apache license", "Apache-2.0"}, {"mit license", "MIT"}, {"bsd 3-clause", "BSD-3-Clause"},
		{"bsd 2-clause", "BSD-2-Clause"}, {"affero general public", "AGPL-3.0"}, {"lesser general public", "LGPL"},
		{"general public license", "GPL"}, {"creative commons attribution-noncommercial", "CC-BY-NC"},
		{"creative commons attribution-sharealike", "CC-BY-SA"}, {"creative commons attribution", "CC-BY"},
		{"llama 3", "Llama-3-Community"}, {"llama 2", "Llama-2-Community"}, {"openrail", "OpenRAIL"},
		{"mozilla public license", "MPL-2.0"},
	} {
		if strings.Contains(l, c.needle) {
			return c.id
		}
	}
	return "unrecognised"
}
