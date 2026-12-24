package scanner

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Pickles produced by CPython's pickle module (protocols 0, 2, 4 and 5): an object whose
// __reduce__ returns (os.system, ("id",)), and an OrderedDict of ordinary values.
var realPickles = map[string]string{
	"evil_p0": "63706f7369780a73797374656d0a70300a285669640a70310a7470320a5270330a2e",
	"safe_p0": "63636f6c6c656374696f6e730a4f726465726564446963740a70300a28745270310a56610a70320a286c70330a49310a6146322e350a6156780a70340a61635f636f646563730a656e636f64650a70350a2856790a70360a566c6174696e310a70370a7470380a5270390a617356620a7031300a28647031310a566e0a7031320a4e73732e",
	"evil_p2": "800263706f7369780a73797374656d0a71005802000000696471018571025271032e",
	"safe_p2": "800263636f6c6c656374696f6e730a4f726465726564446963740a7100295271012858010000006171025d7103284b014740040000000000005801000000787104635f636f646563730a656e636f64650a7105580100000079710658060000006c6174696e31710786710852710965580100000062710a7d710b58010000006e710c4e73752e",
	"evil_p4": "8004951d000000000000008c05706f736978948c0673797374656d9493948c02696494859452942e",
	"safe_p4": "8004954b000000000000008c0b636f6c6c656374696f6e73948c0b4f72646572656444696374949394295294288c0161945d94284b014740040000000000008c01789443017994658c0162947d948c016e944e73752e",
	"evil_p5": "8005951d000000000000008c05706f736978948c0673797374656d9493948c02696494859452942e",
	"safe_p5": "8005954b000000000000008c0b636f6c6c656374696f6e73948c0b4f72646572656444696374949394295294288c0161945d94284b014740040000000000008c01789443017994658c0162947d948c016e944e73752e",
}

func pickleBytes(t *testing.T, key string) []byte {
	t.Helper()
	b, err := hex.DecodeString(realPickles[key])
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func findingIDs(vs []Vulnerability) map[string]Vulnerability {
	out := map[string]Vulnerability{}
	for _, v := range vs {
		out[v.ID] = v
	}
	return out
}

// writeTemp writes data where the pipeline would: a file with no extension.
func writeArtifactTemp(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "artifact-1-1")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tgzBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(data)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func safetensorsBytes(t *testing.T, tensors map[string][]float32, offsetsOverride map[string][2]int64) []byte {
	t.Helper()
	header := map[string]interface{}{"__metadata__": map[string]string{"format": "pt"}}
	var data bytes.Buffer
	for name, vals := range tensors {
		start := int64(data.Len())
		for _, v := range vals {
			binary.Write(&data, binary.LittleEndian, math.Float32bits(v))
		}
		off := [2]int64{start, int64(data.Len())}
		if o, ok := offsetsOverride[name]; ok {
			off = o
		}
		header[name] = map[string]interface{}{"dtype": "F32", "shape": []int{len(vals)}, "data_offsets": off}
	}
	hb, _ := json.Marshal(header)
	var out bytes.Buffer
	binary.Write(&out, binary.LittleEndian, uint64(len(hb)))
	out.Write(hb)
	out.Write(data.Bytes())
	return out.Bytes()
}

// --- format sniffing ---

func TestSniffFormatIgnoresMissingExtension(t *testing.T) {
	cases := map[string]struct {
		data     []byte
		original string
		want     string
	}{
		"pickle p4":        {pickleBytes(t, "safe_p4"), "", formatPickle},
		"pickle p0":        {pickleBytes(t, "evil_p0"), "", formatPickle},
		"zip":              {zipBytes(t, map[string][]byte{"a": []byte("x")}), "", formatZip},
		"gzip":             {tgzBytes(t, map[string][]byte{"a": []byte("x")}), "", formatGzip},
		"safetensors":      {safetensorsBytes(t, map[string][]float32{"w": {1, 2}}, nil), "", formatSafetensors},
		"hdf5":             {[]byte("\x89HDF\r\n\x1a\n rest"), "", formatHDF5},
		"gguf":             {append([]byte("GGUF"), make([]byte, 20)...), "", formatGGUF},
		"npy":              {[]byte("\x93NUMPY\x01\x00"), "", formatNumpy},
		"parquet":          {[]byte("PAR1xxxx"), "", formatParquet},
		"csv no name":      {[]byte("id,name,email\n1,a,b\n2,c,d\n"), "", formatCSV},
		"tsv":              {[]byte("id\tname\n1\ta\n2\tb\n"), "", formatCSV},
		"jsonl":            {[]byte("{\"a\":1}\n{\"a\":2}\n"), "", formatJSONL},
		"json":             {[]byte("[{\"a\":1},\n{\"a\":2}]"), "", formatJSON},
		"onnx by name":     {[]byte("\x08\x07\x12\x07pytorch"), "model.onnx", formatONNX},
		"renamed pickle":   {pickleBytes(t, "evil_p2"), "weights.safetensors", formatPickle},
		"text":             {[]byte("hello world, this is prose"), "", formatText},
		"binary unknown":   {[]byte{0x00, 0x01, 0x02, 0xff}, "", formatUnknown},
		"windows path":     {[]byte("\x08\x07"), `C:\models\net.onnx`, formatONNX},
		"name not trusted": {[]byte("\x89HDF\r\n\x1a\n"), "data.csv", formatHDF5},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := sniffFormat(writeArtifactTemp(t, c.data), originalFilename(map[string]interface{}{"original_filename": c.original})); got != c.want {
				t.Fatalf("sniffFormat = %q, want %q", got, c.want)
			}
		})
	}
}

// --- pickle analysis ---

func TestAnalyzePickleFlagsCodeExecutionInEveryProtocol(t *testing.T) {
	for _, proto := range []string{"p0", "p2", "p4", "p5"} {
		t.Run(proto, func(t *testing.T) {
			rep := analyzePickle(bytes.NewReader(pickleBytes(t, "evil_"+proto)))
			if rep.Err != "" || rep.Truncated {
				t.Fatalf("report = %+v", rep)
			}
			got := findingIDs(pickleFindings(rep, "x.pkl", "pickle"))
			v, ok := got["PICKLE-RCE-001"]
			if !ok || v.Severity != "CRITICAL" || !strings.Contains(v.Description, "posix.system") {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
}

func TestAnalyzePickleAcceptsOrdinaryData(t *testing.T) {
	for _, proto := range []string{"p0", "p2", "p4", "p5"} {
		t.Run(proto, func(t *testing.T) {
			rep := analyzePickle(bytes.NewReader(pickleBytes(t, "safe_"+proto)))
			got := findingIDs(pickleFindings(rep, "x.pkl", "pickle"))
			if len(got) != 1 || got["PICKLE-WARN-001"].Severity != "LOW" {
				t.Fatalf("an OrderedDict of plain values must only get the format advisory: %+v (report %+v)", got, rep)
			}
		})
	}
}

func TestAnalyzePickleEdgeCases(t *testing.T) {
	t.Run("unknown import", func(t *testing.T) {
		p := []byte("\x80\x02cmypkg.models\nNet\nq\x00)\x81q\x01.")
		got := findingIDs(pickleFindings(analyzePickle(bytes.NewReader(p)), "m.pt", "PyTorch checkpoint"))
		if got["PICKLE-IMPORT-001"].Severity != "MEDIUM" || !strings.Contains(got["PICKLE-IMPORT-001"].Description, "mypkg.models.Net") {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("builtins eval via stack global", func(t *testing.T) {
		p := []byte("\x80\x04\x8c\x08builtins\x94\x8c\x04eval\x94\x93\x94\x8c\x0bprint('hi')\x94\x85\x94R\x94.")
		got := findingIDs(pickleFindings(analyzePickle(bytes.NewReader(p)), "x", "pickle"))
		if _, ok := got["PICKLE-RCE-001"]; !ok {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("stack global through memo", func(t *testing.T) {
		// module and name pushed, memoised, popped and fetched back with BINGET
		p := []byte("\x80\x04\x8c\x02os\x94\x8c\x06system\x940\x30h\x00h\x01\x93\x94\x8c\x02id\x85R.")
		got := findingIDs(pickleFindings(analyzePickle(bytes.NewReader(p)), "x", "pickle"))
		if _, ok := got["PICKLE-RCE-001"]; !ok {
			t.Fatalf("an import assembled from memo entries must still be seen: %+v", got)
		}
	})
	t.Run("extension registry", func(t *testing.T) {
		p := []byte("\x80\x02\x82\x01)R.")
		if _, ok := findingIDs(pickleFindings(analyzePickle(bytes.NewReader(p)), "x", "pickle"))["PICKLE-EXT-001"]; !ok {
			t.Fatal("EXT opcodes must be flagged")
		}
	})
	t.Run("malformed", func(t *testing.T) {
		got := findingIDs(pickleFindings(analyzePickle(bytes.NewReader([]byte("\x80\x02\xff"))), "x", "pickle"))
		if _, ok := got["PICKLE-MALFORMED-001"]; !ok {
			t.Fatalf("findings = %+v", got)
		}
	})
	t.Run("huge string is skipped not buffered", func(t *testing.T) {
		var b bytes.Buffer
		b.WriteString("\x80\x04\x8e")
		binary.Write(&b, binary.LittleEndian, uint64(32<<20))
		b.Write(make([]byte, 32<<20))
		b.WriteString("0.")
		rep := analyzePickle(&b)
		if rep.Err != "" || rep.Truncated {
			t.Fatalf("report = %+v", rep)
		}
	})
	t.Run("length beyond limit", func(t *testing.T) {
		var b bytes.Buffer
		b.WriteString("\x80\x04\x8e")
		binary.Write(&b, binary.LittleEndian, uint64(1<<40))
		if !analyzePickle(&b).Truncated {
			t.Fatal("a declared length past the analysis limit must stop the analysis")
		}
	})
}

func TestClassifyPickleGlobal(t *testing.T) {
	cases := map[pickleGlobal]pickleVerdict{
		{"torch._utils", "_rebuild_tensor_v2"}:                 pickleSafe,
		{"collections", "OrderedDict"}:                         pickleSafe,
		{"numpy.core.multiarray", "_reconstruct"}:              pickleSafe,
		{"_codecs", "encode"}:                                  pickleSafe,
		{"subprocess", "Popen"}:                                pickleDangerous,
		{"os.path", "join"}:                                    pickleDangerous,
		{"builtins", "exec"}:                                   pickleDangerous,
		{"builtins", "getattr"}:                                pickleDangerous,
		{"torch", "load"}:                                      pickleDangerous,
		{"torch.nn.modules.linear", "Linear"}:                  pickleSafe,
		{"pathlib", "PosixPath"}:                               pickleSafe,
		{"sklearn.ensemble._forest", "RandomForestClassifier"}: pickleSafe,
		{"myapp", "Model"}:                                     pickleUnknown,
		{"myapp", "__getattribute__"}:                          pickleDangerous,
	}
	for g, want := range cases {
		if got := classifyPickleGlobal(g); got != want {
			t.Errorf("%s: got %d, want %d", g, got, want)
		}
	}
}

// --- AI model scanner ---

func scanModel(t *testing.T, data []byte, original string) *ScanResult {
	t.Helper()
	res, err := NewAIModelScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, data), "model", map[string]interface{}{"original_filename": original})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestAIModelScannerFindsPayloadsWithoutFileExtensions(t *testing.T) {
	evil := pickleBytes(t, "evil_p2")
	cases := map[string]struct {
		data     []byte
		original string
		want     string
	}{
		"raw pickle":       {evil, "model.pkl", "PICKLE-RCE-001"},
		"no name at all":   {evil, "", "PICKLE-RCE-001"},
		"pytorch zip":      {zipBytes(t, map[string][]byte{"archive/data.pkl": evil, "archive/version": []byte("3\n"), "archive/data/0": make([]byte, 64)}), "model.pt", "PICKLE-RCE-001"},
		"repo tarball":     {tgzBytes(t, map[string][]byte{"repo/pytorch_model.bin": zipBytes(t, map[string][]byte{"archive/data.pkl": evil}), "repo/README.md": []byte("---\nlicense: apache-2.0\n---\n")}), "repo.tar.gz", "PICKLE-RCE-001"},
		"npy object array": {append(npyHeader("{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"), evil...), "x.npy", "PICKLE-RCE-001"},
		"npz member":       {zipBytes(t, map[string][]byte{"arr_0.npy": append(npyHeader("{'descr': '|O', 'fortran_order': False, 'shape': (1,), }"), evil...)}), "x.npz", "PICKLE-RCE-001"},
		"keras lambda":     {zipBytes(t, map[string][]byte{"config.json": []byte(`{"class_name":"Functional","config":{"layers":[{"class_name":"Lambda","config":{"function":"..."}}]}}`), "model.weights.h5": []byte("\x89HDF\r\n\x1a\n")}), "m.keras", "KERAS-LAMBDA-001"},
		"hdf5 lambda":      {append([]byte("\x89HDF\r\n\x1a\n...model_config..."), []byte(`{"class_name": "Lambda"}`)...), "m.h5", "KERAS-LAMBDA-001"},
		"zip slip":         {zipBytes(t, map[string][]byte{"../../etc/cron.d/x": []byte("*")}), "m.zip", "MODEL-ARCHIVE-001"},
		"bad safetensors":  {safetensorsBytes(t, map[string][]float32{"w": {1, 2}}, map[string][2]int64{"w": {0, 1 << 30}}), "m.safetensors", "MODEL-INTEGRITY-002"},
		"bad gguf":         {append([]byte("GGUF\x03\x00\x00\x00"), bytes.Repeat([]byte{0xff}, 16)...), "m.gguf", "MODEL-INTEGRITY-002"},
		"onnx traversal":   {append([]byte("\x08\x07junk"), append([]byte("\x0a\x08location\x12\x10../../etc/passw"), 'd')...), "m.onnx", "ONNX-EXTDATA-001"},
		"nc license":       {zipBytes(t, map[string][]byte{"README.md": []byte("---\nlicense: cc-by-nc-4.0\n---\n"), "model.safetensors": safetensorsBytes(t, map[string][]float32{"w": {1}}, nil)}), "repo.zip", "LICENSE-NC-001"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := scanModel(t, c.data, c.original)
			got := findingIDs(res.Vulnerabilities)
			if _, ok := got[c.want]; !ok {
				t.Fatalf("want %s, got %+v (metadata %+v)", c.want, got, res.Metadata)
			}
			if res.Metadata[ScanErrorMetadataKey] != nil {
				t.Errorf("unexpected scan error: %v", res.Metadata[ScanErrorMetadataKey])
			}
		})
	}
}

func TestAIModelScannerCleanModelsHaveNoSecurityFindings(t *testing.T) {
	cases := map[string]struct {
		data     []byte
		original string
	}{
		"safetensors": {safetensorsBytes(t, map[string][]float32{"w": {1, 2, 3}, "b": {0}}, nil), "model.safetensors"},
		"repo zip":    {zipBytes(t, map[string][]byte{"model.safetensors": safetensorsBytes(t, map[string][]float32{"w": {1}}, nil), "LICENSE": []byte("Apache License\nVersion 2.0"), "config.json": []byte(`{"architectures":["BertModel"]}`)}), "repo.zip"},
		"keras safe":  {zipBytes(t, map[string][]byte{"config.json": []byte(`{"class_name":"Sequential","module":"keras","config":{"layers":[{"class_name":"Dense","module":"keras.layers"}]}}`)}), "m.keras"},
		"onnx local":  {[]byte("\x08\x07\x0a\x08location\x12\x0cweights.data"), "m.onnx"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			res := scanModel(t, c.data, c.original)
			if len(res.Vulnerabilities) != 0 {
				t.Fatalf("findings = %+v", res.Vulnerabilities)
			}
		})
	}
}

func npyHeader(dict string) []byte {
	h := []byte(dict)
	for (10+len(h)+1)%64 != 0 {
		h = append(h, ' ')
	}
	h = append(h, '\n')
	out := []byte("\x93NUMPY\x01\x00")
	out = binary.LittleEndian.AppendUint16(out, uint16(len(h)))
	return append(out, h...)
}

// --- backdoor (weight statistics) scanner ---

func TestBackdoorScannerNeverLoadsPickles(t *testing.T) {
	res, err := NewAIModelBackdoorScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, pickleBytes(t, "evil_p4")), "model", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata["skipped"] != true || len(res.Vulnerabilities) != 0 {
		t.Fatalf("a pickle must be skipped, never analysed by loading it: %+v", res)
	}
}

func TestBackdoorScannerWeightStatistics(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	normal := make([]float32, 50_000)
	for i := range normal {
		normal[i] = float32(rng.NormFloat64() * 0.02)
	}
	spiked := append([]float32(nil), normal...)
	for i := 0; i < 200; i++ {
		spiked[i*250] = 5 // isolated huge weights
	}
	scan := func(tensors map[string][]float32) *ScanResult {
		res, err := NewAIModelBackdoorScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, safetensorsBytes(t, tensors, nil)), "model", nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := scan(map[string][]float32{"layer.weight": normal}); len(res.Vulnerabilities) != 0 {
		t.Fatalf("normally distributed weights flagged: %+v", res.Vulnerabilities)
	}
	got := findingIDs(scan(map[string][]float32{"layer.weight": spiked}).Vulnerabilities)
	if _, ok := got["BACKDOOR-OUTLIER-001"]; !ok {
		t.Fatalf("isolated extreme weights not flagged: %+v", got)
	}
	for _, v := range got {
		if v.Severity == "HIGH" || v.Severity == "CRITICAL" {
			t.Errorf("statistical indicators must stay advisory, got %s %s", v.ID, v.Severity)
		}
	}
}

func TestDecodeHalfPrecision(t *testing.T) {
	for bits, want := range map[uint16]float64{0x3c00: 1, 0xc000: -2, 0x0000: 0, 0x3800: 0.5} {
		b := binary.LittleEndian.AppendUint16(nil, bits)
		if got := decodeFloat(b, "F16"); got != want {
			t.Errorf("F16 %#04x = %v, want %v", bits, got, want)
		}
	}
	if got := decodeFloat(binary.LittleEndian.AppendUint16(nil, 0x3f80), "BF16"); got != 1 {
		t.Errorf("BF16 1.0 = %v", got)
	}
}

// --- dataset scanner ---

func scanDataset(t *testing.T, data []byte, original string) *ScanResult {
	t.Helper()
	var meta map[string]interface{}
	if original != "" {
		meta = map[string]interface{}{"original_filename": original}
	}
	res, err := NewDatasetScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, data), "dataset", meta)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDatasetScannerDetectsFormatAndValidatedPII(t *testing.T) {
	csvData := "id,note\n1,card 4111 1111 1111 1111\n2,ssn 123-45-6789\n3,iban DE89 3704 0044 0532 0130 00\n"
	res := scanDataset(t, []byte(csvData), "")
	if res.Metadata["detected_format"] != "csv" {
		t.Fatalf("format = %v", res.Metadata["detected_format"])
	}
	got := findingIDs(res.Vulnerabilities)
	for _, id := range []string{"PII-CREDIT-CARD-NUMBER", "PII-SOCIAL-SECURITY-NUMBER", "PII-IBAN"} {
		v, ok := got[id]
		if !ok {
			t.Errorf("missing %s in %v", id, keys(got))
			continue
		}
		if strings.Contains(v.Description, "4111") || strings.Contains(v.Description, "6789") {
			t.Errorf("%s leaks the matched value: %s", id, v.Description)
		}
		if v.Package != "artifact-1-1" {
			t.Errorf("package = %q", v.Package)
		}
	}
}

func TestDatasetScannerRejectsLookalikeNumbers(t *testing.T) {
	// Numbers that match the PII patterns but fail check digits or reserved ranges.
	csvData := "id,value\n1,4111 1111 1111 1112\n2,000-12-3456\n3,666-12-3456\n4,1.2.3.4\n5,192.168.1.1\n6,5551234\n"
	got := findingIDs(scanDataset(t, []byte(csvData), "numbers.csv").Vulnerabilities)
	for _, id := range []string{"PII-CREDIT-CARD-NUMBER", "PII-SOCIAL-SECURITY-NUMBER", "PII-IPV4-ADDRESS", "PII-PHONE-NUMBER", "PII-PASSPORT-NUMBER"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s must not fire on look-alike numbers", id)
		}
	}
}

func TestDatasetScannerSamplesBeyondTheFirstRows(t *testing.T) {
	var b strings.Builder
	b.WriteString("id,value\n")
	for i := 0; b.Len() < 20<<20; i++ {
		b.WriteString("1,plain\n")
	}
	b.WriteString("2,contact jane.doe@example.org\n")
	got := findingIDs(scanDataset(t, []byte(b.String()), "big.csv").Vulnerabilities)
	if _, ok := got["PII-EMAIL-ADDRESS"]; !ok {
		t.Fatal("PII at the end of a 20 MiB file must be sampled")
	}
}

func TestDatasetScannerStreamsJSON(t *testing.T) {
	if got := findingIDs(scanDataset(t, []byte(`[{"a":1},{"a":2}`), "d.json").Vulnerabilities); got["JSON-INVALID-001"].ID == "" {
		t.Fatalf("truncated JSON must be reported: %v", keys(got))
	}
	if got := findingIDs(scanDataset(t, []byte(`[{"a":1},{"a":2}]`), "d.json").Vulnerabilities); got["JSON-INVALID-001"].ID != "" {
		t.Fatal("valid JSON reported invalid")
	}
	deep := strings.Repeat("[", datasetJSONMaxDepth+1) + strings.Repeat("]", datasetJSONMaxDepth+1)
	if got := findingIDs(scanDataset(t, []byte(deep), "d.json").Vulnerabilities); got["JSON-INVALID-001"].ID == "" {
		t.Fatal("pathological nesting must be reported")
	}
}

func TestDatasetScannerScansFilesInsideArchives(t *testing.T) {
	data := zipBytes(t, map[string][]byte{
		"train/part-0.csv": []byte("id,ssn\n1,123-45-6789\n2,234-56-7890\n"),
		"README.md":        []byte("docs"),
		"../escape.csv":    []byte("a,b\n1,2\n"),
	})
	res := scanDataset(t, data, "")
	got := findingIDs(res.Vulnerabilities)
	ssn, ok := got["PII-SOCIAL-SECURITY-NUMBER"]
	if !ok || ssn.Package != "artifact-1-1!train/part-0.csv" {
		t.Fatalf("PII inside the archive must be found and attributed to its entry: %+v", got)
	}
	if _, ok := got["DATASET-ARCHIVE-001"]; !ok {
		t.Fatal("a path-traversal entry must be flagged")
	}
	tgz := tgzBytes(t, map[string][]byte{"data/users.jsonl": []byte("{\"email\":\"a.b@example.com\"}\n{\"email\":\"c.d@example.com\"}\n")})
	if got := findingIDs(scanDataset(t, tgz, "ds.tar.gz").Vulnerabilities); got["PII-EMAIL-ADDRESS"].ID == "" {
		t.Fatalf("PII inside a tar.gz must be found: %v", keys(got))
	}
}

func keys(m map[string]Vulnerability) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// --- Helm chart scanner ---

func scanChart(t *testing.T, files map[string][]byte) (*ScanResult, error) {
	t.Helper()
	return NewHelmChartScanner().ScanWithMetadata(context.Background(), writeArtifactTemp(t, tgzBytes(t, files)), "helm", nil)
}

func TestHelmScannerFindsMisconfigurations(t *testing.T) {
	sub := tgzBytes(t, map[string][]byte{
		"redis/Chart.yaml":            []byte("apiVersion: v2\nname: redis\nversion: 1.0.0\n"),
		"redis/templates/deploy.yaml": []byte("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n      - image: redis\n        resources:\n          limits: {}\n"),
	})
	res, err := scanChart(t, map[string][]byte{
		"app/Chart.yaml":  []byte("apiVersion: v2\nname: app\nversion: 2.0.0\ndependencies:\n- name: redis\n  version: '*'\n  repository: http://charts.example.com\n"),
		"app/values.yaml": []byte("image:\n  tag: latest\nadmin:\n  password: SuperSecret123\n"),
		"app/templates/all.yaml": []byte("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - image: nginx:1.25\n        securityContext:\n          privileged: true\n          capabilities:\n            add: [\"SYS_ADMIN\"]\n---\n" +
			"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nroleRef:\n  kind: ClusterRole\n  name: cluster-admin\n---\n" +
			"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n- apiGroups: [\"*\"]\n  resources: [\"*\"]\n  verbs: [\"*\"]\n---\n" +
			"apiVersion: policy/v1beta1\nkind: PodSecurityPolicy\n"),
		"app/charts/redis-1.0.0.tgz": sub,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := findingIDs(res.Vulnerabilities)
	for _, id := range []string{"HELM-SEC-001", "HELM-SEC-007", "HELM-RBAC-002", "HELM-RBAC-001", "HELM-API-policy-v1beta1",
		"HELM-DEP-001", "HELM-DEP-002", "HELM-SECRET-001", "HELM-IMG-001", "HELM-SEC-004", "HELM-SEC-003"} {
		if _, ok := got[id]; !ok {
			t.Errorf("missing %s; got %v", id, keys(got))
		}
	}
	if got["HELM-SEC-004"].Package != "redis" {
		t.Errorf("subchart findings must name the subchart, got %q", got["HELM-SEC-004"].Package)
	}
	if strings.Contains(got["HELM-SECRET-001"].Description, "SuperSecret123") {
		t.Error("the default credential itself must not be copied into the finding")
	}
	if res.Metadata["chart_name"] != "app" {
		t.Errorf("chart name = %v", res.Metadata["chart_name"])
	}
}

func TestHelmScannerCleanChart(t *testing.T) {
	res, err := scanChart(t, map[string][]byte{
		"web/Chart.yaml":  []byte("apiVersion: v2\nname: web\nversion: 0.1.0\n"),
		"web/values.yaml": []byte("image:\n  tag: \"1.2.3\"\n"),
		"web/templates/deployment.yaml": []byte("apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n      - image: \"{{ .Values.image.repository }}:{{ .Values.image.tag }}\"\n" +
			"        securityContext:\n          runAsNonRoot: true\n          allowPrivilegeEscalation: false\n        resources:\n          limits:\n            cpu: 100m\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Vulnerabilities) != 0 {
		t.Fatalf("findings = %+v", res.Vulnerabilities)
	}
}

func TestHelmScannerRejectsHostileArchives(t *testing.T) {
	if _, err := scanChart(t, map[string][]byte{"../../evil/Chart.yaml": []byte("name: x\nversion: 1\n")}); err == nil {
		t.Error("a path-traversal entry must be refused")
	}
	if _, err := scanChart(t, map[string][]byte{"x/templates/a.yaml": []byte("kind: Pod")}); err == nil {
		t.Error("a chart without Chart.yaml must be refused")
	}
	big := map[string][]byte{"c/Chart.yaml": []byte("apiVersion: v2\nname: c\nversion: 1\n")}
	for i := 0; i < 20; i++ {
		big["c/files/f"+string(rune('a'+i))] = bytes.Repeat([]byte("x"), 4<<20-1)
	}
	if _, err := scanChart(t, big); err == nil {
		t.Error("chart content beyond the total limit must be refused")
	}
}

// --- workflows ---

func TestContentTypesHaveTheirScannersInBuiltInWorkflows(t *testing.T) {
	r := NewScannerRegistry()
	for typ, want := range map[string]string{"helm": "Helm Chart Scanner", "model": "ai-model-security", "dataset": "dataset-security"} {
		wf := r.GetWorkflowForType(typ)
		if wf == nil || wf.Name != typ {
			t.Fatalf("%s falls back to %v", typ, wf)
		}
		found := false
		for _, s := range wf.Scanners {
			found = found || s == want
		}
		if !found {
			t.Errorf("%s workflow lacks %s: %v", typ, want, wf.Scanners)
		}
		for _, s := range wf.Scanners {
			if s == "ai-model-backdoor-detector" {
				t.Error("the advisory backdoor scanner must stay opt-in")
			}
		}
	}
}

func TestDatasetScannerLabelImbalance(t *testing.T) {
	const id = "POISONING-LABEL-IMBALANCE-001"
	csvRows := func(n int, label func(i int) string) []byte {
		var b strings.Builder
		b.WriteString("id,feature,label\n")
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "%d,%d.5,%s\n", i, i, label(i))
		}
		return []byte(b.String())
	}
	cases := []struct {
		name string
		data []byte
		want bool
	}{
		{"balanced binary", csvRows(200, func(i int) string { return fmt.Sprint(i % 2) }), false},
		{"mild imbalance", csvRows(200, func(i int) string { return map[bool]string{true: "1", false: "0"}[i%5 == 0] }), false},
		{"severe imbalance", csvRows(1000, func(i int) string { return map[bool]string{true: "spam", false: "ham"}[i%50 == 0] }), true},
		{"unique last column", csvRows(200, func(i int) string { return fmt.Sprintf("note %d", i) }), false},
		{"too few rows", csvRows(20, func(i int) string { return map[bool]string{true: "1", false: "0"}[i == 0] }), false},
	}
	for _, tc := range cases {
		_, got := findingIDs(scanDataset(t, tc.data, "d.csv").Vulnerabilities)[id]
		if got != tc.want {
			t.Errorf("%s: %s reported = %v, want %v", tc.name, id, got, tc.want)
		}
	}
}

func TestDatasetScannerJSONLColumnsAreStable(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, `{"label":"%d","text":"row %d","id":%d}`+"\n", i%2, i, i)
	}
	s := NewDatasetScanner()
	path := writeArtifactTemp(t, []byte(b.String()))
	for i := 0; i < 20; i++ {
		rows, err := s.sampleRowsFromFile(path, "jsonl", 10)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(rows[3], "|"); got != "3|1|row 3" {
			t.Fatalf("row = %q, want columns in key order", got)
		}
	}
}
