package scanner

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"time"
)

// AIModelBackdoorScanner computes weight statistics that published backdoor research
// associates with trojaned layers (heavy-tailed weight distributions, isolated extreme
// weights) and reports the layers that stand out.
//
// It reads safetensors weights directly, in Go, sampling a bounded number of values per
// tensor, and never loads a model with an ML framework: loading a pickle-based checkpoint
// runs any code embedded in it. Other formats are reported as not analysed. The statistics
// are indicators for review, not proof of a backdoor, so findings are advisory (LOW/MEDIUM);
// the scanner is opt-in through tenant scan workflows rather than part of the built-in one.
type AIModelBackdoorScanner struct {
	name           string
	supportedTypes []string
}

const (
	backdoorSamplesPerTensor = 65_536
	backdoorMaxTensors       = 20_000
	backdoorMinElements      = 1_024     // smaller tensors (biases, norms) carry no signal
	backdoorKurtosisAlert    = 50.0      // excess kurtosis far beyond trained-weight norms
	backdoorOutlierZ         = 12.0      // a weight this many standard deviations out
	backdoorOutlierShare     = 0.001     // share of sampled weights beyond backdoorOutlierZ
	backdoorMaxRead          = 256 << 20 // bytes read in total across sampled tensors
)

func NewAIModelBackdoorScanner() *AIModelBackdoorScanner {
	return &AIModelBackdoorScanner{
		name:           "ai-model-backdoor-detector",
		supportedTypes: []string{"model", "pytorch", "onnx", "tensorflow", "keras"},
	}
}

func (s *AIModelBackdoorScanner) Name() string             { return s.name }
func (s *AIModelBackdoorScanner) SupportedTypes() []string { return s.supportedTypes }
func (s *AIModelBackdoorScanner) IsAvailable() bool        { return true }

func (s *AIModelBackdoorScanner) Supports(artifactType string) bool {
	for _, t := range s.supportedTypes {
		if t == artifactType {
			return true
		}
	}
	return false
}

func (s *AIModelBackdoorScanner) Scan(ctx context.Context, artifactPath, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

// tensorStats is what was measured for one tensor.
type tensorStats struct {
	Name     string
	Elements int64
	Kurtosis float64
	Outliers float64 // share of sampled values beyond backdoorOutlierZ
}

func (s *AIModelBackdoorScanner) ScanWithMetadata(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()
	name := originalFilename(metadata)
	if name == "" {
		name = path.Base(artifactPath)
	}
	res := &ScanResult{
		ScannerName:     s.name,
		ScannerVersion:  "2.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: []Vulnerability{},
		Metadata:        map[string]interface{}{"analysis_type": "weight-statistics"},
	}
	finish := func() (*ScanResult, error) {
		res.Summary = calculateSummary(res.Vulnerabilities)
		res.ScanDuration = time.Since(start).Seconds()
		return res, nil
	}

	if f := sniffFormat(artifactPath, name); f != formatSafetensors {
		res.Metadata["skipped"] = true
		res.Metadata["skip_reason"] = fmt.Sprintf("weight statistics are computed for safetensors files only (this file is %s); pickle-based checkpoints are never loaded", f)
		return finish()
	}
	stats, analysed, err := safetensorsStats(ctx, artifactPath)
	if err != nil {
		res.Metadata["skipped"] = true
		res.Metadata["skip_reason"] = "the safetensors file could not be read: " + err.Error()
		return finish()
	}
	res.Metadata["tensors_analysed"] = analysed

	var heavy, outliers []tensorStats
	for _, t := range stats {
		if t.Kurtosis > backdoorKurtosisAlert {
			heavy = append(heavy, t)
		}
		if t.Outliers > backdoorOutlierShare {
			outliers = append(outliers, t)
		}
	}
	refs := []string{"https://arxiv.org/abs/1708.06733", "https://people.cs.uchicago.edu/~ravenben/publications/pdf/backdoor-sp19.pdf"}
	if len(heavy) > 0 {
		sort.Slice(heavy, func(i, j int) bool { return heavy[i].Kurtosis > heavy[j].Kurtosis })
		res.Vulnerabilities = append(res.Vulnerabilities, Vulnerability{
			ID: "BACKDOOR-WEIGHT-001", Severity: "MEDIUM", Package: name,
			Title: "Layers with extremely heavy-tailed weights",
			Description: fmt.Sprintf("%d of %d analysed tensors have excess kurtosis above %.0f (highest: %s at %.1f). "+
				"Injected backdoors can show up this way; so can some legitimate architectures (for example LLM outlier features). Review the model's provenance.",
				len(heavy), analysed, backdoorKurtosisAlert, heavy[0].Name, heavy[0].Kurtosis),
			References: refs,
		})
	}
	if len(outliers) > 0 {
		sort.Slice(outliers, func(i, j int) bool { return outliers[i].Outliers > outliers[j].Outliers })
		res.Vulnerabilities = append(res.Vulnerabilities, Vulnerability{
			ID: "BACKDOOR-OUTLIER-001", Severity: "LOW", Package: name,
			Title: "Isolated extreme weights",
			Description: fmt.Sprintf("%d tensors have more than %.1f%% of sampled weights beyond %.0f standard deviations (highest: %s, %.2f%%). "+
				"Treat as an indicator for review, not as proof of tampering.",
				len(outliers), backdoorOutlierShare*100, backdoorOutlierZ, outliers[0].Name, outliers[0].Outliers*100),
			References: refs,
		})
	}
	return finish()
}

// safetensorsStats samples each floating-point tensor of a safetensors file.
func safetensorsStats(ctx context.Context, p string) ([]tensorStats, int, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	lb := make([]byte, 8)
	if _, err := io.ReadFull(f, lb); err != nil {
		return nil, 0, err
	}
	n := binary.LittleEndian.Uint64(lb)
	if n > safetensorsMaxHeader || int64(n)+8 > info.Size() {
		return nil, 0, fmt.Errorf("invalid header length %d", n)
	}
	hb := make([]byte, n)
	if _, err := io.ReadFull(f, hb); err != nil {
		return nil, 0, err
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(hb, &header); err != nil {
		return nil, 0, fmt.Errorf("header is not JSON: %w", err)
	}
	base := int64(8 + n)
	names := make([]string, 0, len(header))
	for k := range header {
		if k != "__metadata__" {
			names = append(names, k)
		}
	}
	sort.Strings(names)

	var out []tensorStats
	analysed := 0
	var budget int64 = backdoorMaxRead
	for _, k := range names {
		if ctx.Err() != nil || analysed >= backdoorMaxTensors || budget <= 0 {
			break
		}
		var t struct {
			Dtype   string  `json:"dtype"`
			Offsets []int64 `json:"data_offsets"`
		}
		if json.Unmarshal(header[k], &t) != nil || len(t.Offsets) != 2 {
			continue
		}
		width := map[string]int64{"F32": 4, "F16": 2, "BF16": 2}[t.Dtype]
		if width == 0 {
			continue
		}
		elems := (t.Offsets[1] - t.Offsets[0]) / width
		if elems < backdoorMinElements || base+t.Offsets[1] > info.Size() {
			continue
		}
		vals, read, err := sampleTensor(f, base+t.Offsets[0], elems, width, t.Dtype)
		if err != nil {
			continue
		}
		budget -= read
		analysed++
		kurt, share := weightMoments(vals)
		out = append(out, tensorStats{Name: k, Elements: elems, Kurtosis: kurt, Outliers: share})
	}
	return out, analysed, nil
}

// sampleTensor reads up to backdoorSamplesPerTensor evenly spaced values, in contiguous
// blocks so the read stays sequential-ish on erasure-coded storage.
func sampleTensor(f *os.File, off, elems, width int64, dtype string) ([]float64, int64, error) {
	const block = 1024
	want := int64(backdoorSamplesPerTensor)
	if elems < want {
		want = elems
	}
	blocks := (want + block - 1) / block
	stride := elems / blocks
	vals := make([]float64, 0, want)
	buf := make([]byte, block*width)
	var read int64
	for b := int64(0); b < blocks; b++ {
		start := b * stride
		count := int64(block)
		if start+count > elems {
			count = elems - start
		}
		if count <= 0 {
			break
		}
		chunk := buf[:count*width]
		if _, err := f.ReadAt(chunk, off+start*width); err != nil {
			return nil, read, err
		}
		read += int64(len(chunk))
		for i := int64(0); i < count; i++ {
			v := decodeFloat(chunk[i*width:(i+1)*width], dtype)
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				vals = append(vals, v)
			}
		}
	}
	return vals, read, nil
}

func decodeFloat(b []byte, dtype string) float64 {
	switch dtype {
	case "F32":
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(b)))
	case "BF16":
		return float64(math.Float32frombits(uint32(binary.LittleEndian.Uint16(b)) << 16))
	default: // F16
		h := binary.LittleEndian.Uint16(b)
		sign := uint32(h>>15) << 31
		exp := uint32(h>>10) & 0x1f
		mant := uint32(h & 0x3ff)
		switch {
		case exp == 0 && mant == 0:
			return float64(math.Float32frombits(sign))
		case exp == 0: // subnormal
			return float64(float32(mant)/1024.0*float32(math.Pow(2, -14))) * signOf(sign)
		case exp == 31:
			return math.NaN()
		}
		return float64(math.Float32frombits(sign | (exp+112)<<23 | mant<<13))
	}
}

func signOf(sign uint32) float64 {
	if sign != 0 {
		return -1
	}
	return 1
}

// weightMoments returns the excess kurtosis of vals and the share beyond backdoorOutlierZ.
func weightMoments(vals []float64) (float64, float64) {
	if len(vals) < 4 {
		return 0, 0
	}
	var mean float64
	for _, v := range vals {
		mean += v
	}
	mean /= float64(len(vals))
	var m2, m4 float64
	for _, v := range vals {
		d := v - mean
		d2 := d * d
		m2 += d2
		m4 += d2 * d2
	}
	m2 /= float64(len(vals))
	m4 /= float64(len(vals))
	if m2 == 0 {
		return 0, 0
	}
	sd := math.Sqrt(m2)
	out := 0
	for _, v := range vals {
		if math.Abs(v-mean)/sd > backdoorOutlierZ {
			out++
		}
	}
	return m4/(m2*m2) - 3, float64(out) / float64(len(vals))
}
