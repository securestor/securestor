package scanner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"golang.org/x/text/encoding/unicode"
)

// How a dataset reaches its data files: through archives, compressed files and text encodings,
// nested in any order.

const (
	datasetMaxDepth      = 4         // archives and compressed files nested in each other
	datasetMaxContainers = 50        // nested archives and compressed files opened
	datasetExpandedMax   = 256 << 20 // bytes examined of one compressed, re-encoded or nested file
)

// datasetRun is the state of one dataset scan.
type datasetRun struct {
	ctx        context.Context
	dir        string // private directory for samples
	vulns      []Vulnerability
	scanned    []string // data files examined inside archives
	entries    int
	containers int
	capped     bool // more data files than datasetMaxArchiveFiles

	containersCapped bool // more nested archives than datasetMaxContainers
}

func (r *datasetRun) notExamined(display, why string) {
	r.vulns = append(r.vulns, Vulnerability{ID: "DATASET-SAMPLED-001", Severity: "INFO", Package: display, Title: "Not fully examined",
		Description: why})
}

// spool copies up to max bytes of src to a sample file, and reports whether there was more.
func (r *datasetRun) spool(src io.Reader, max int64) (p string, more bool, err error) {
	f, err := os.CreateTemp(r.dir, "sample-*")
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(src, max))
	if n == max && err == nil {
		extra, _ := io.ReadFull(src, make([]byte, 1))
		more = extra > 0
	}
	return f.Name(), more, err
}

// scanPath examines the file at p, called name, opening it first when it is an archive, a
// compressed file or UTF-16 text. It returns the checks' metadata for a plain data file.
func (s *DatasetScanner) scanPath(r *datasetRun, p, name, display string, depth int) map[string]interface{} {
	format := datasetFormat(p, name)
	container := format == "zip" || format == "tar" || format == "tar.gz" || format == "gz" || isCompressed(format)
	if container && depth > 0 {
		r.containers++
		if depth > datasetMaxDepth || r.containers > datasetMaxContainers {
			r.notExamined(display, fmt.Sprintf("Only %d levels and %d files of nested archives are opened; this one was not.", datasetMaxDepth, datasetMaxContainers))
			return nil
		}
	}
	switch {
	case format == "zip" || format == "tar" || format == "tar.gz":
		s.scanArchive(r, p, display, format, depth)
		return nil
	case container:
		kind := format
		if kind == "gz" {
			kind = formatGzip
		}
		return s.scanCompressed(r, p, name, display, kind, depth)
	}
	if order, ok := utf16Order(p); ok {
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		text, more, err := r.spool(unicode.UTF16(order, unicode.UseBOM).NewDecoder().Reader(f), datasetExpandedMax)
		if err == nil {
			defer os.Remove(text)
			if more {
				r.notExamined(display, fmt.Sprintf("Only the first %d MiB of the text were examined.", datasetExpandedMax>>20))
			}
			p, format = text, datasetFormat(text, name)
		}
	}
	vulns, meta := s.scanOne(r.ctx, p, display, format)
	r.vulns = append(r.vulns, vulns...)
	return meta
}

func (s *DatasetScanner) scanCompressed(r *datasetRun, p, name, display, format string, depth int) map[string]interface{} {
	corrupt := func(err error) {
		r.vulns = append(r.vulns, Vulnerability{ID: "ARCHIVE-CORRUPT-001", Severity: "MEDIUM", Package: display, Title: "Corrupted archive",
			Description: fmt.Sprintf("The %s-compressed file cannot be read to the end: %v", format, err)})
	}
	f, err := os.Open(p)
	if err != nil {
		corrupt(err)
		return nil
	}
	defer f.Close()
	dz, err := decompressor(format, f)
	if err != nil {
		corrupt(err)
		return nil
	}
	plain, more, err := r.spool(dz, datasetExpandedMax)
	if plain != "" {
		defer os.Remove(plain)
	}
	if err != nil {
		corrupt(err) // what was read before the damage is still examined
		if plain == "" {
			return nil
		}
	}
	if more {
		r.notExamined(display, fmt.Sprintf("Only the first %d MiB of the decompressed data were examined.", datasetExpandedMax>>20))
	}
	switch path.Ext(strings.ToLower(name)) {
	case ".gz", ".bz2", ".xz", ".lzma", ".lz4", ".tgz":
		name = name[:strings.LastIndexByte(name, '.')]
	}
	return s.scanPath(r, plain, name, display, depth+1)
}

// pickleFindingsIn reports pickles anywhere in the dataset: loading a pickled dataset
// (pandas.read_pickle, numpy.load with allow_pickle) runs code exactly as a pickled model does.
func pickleFindingsIn(ctx context.Context, artifactPath string, metadata map[string]interface{}) []Vulnerability {
	res, err := NewAIModelScanner().ScanWithMetadata(ctx, artifactPath, "dataset", metadata)
	if err != nil {
		return nil
	}
	var out []Vulnerability
	for _, v := range res.Vulnerabilities {
		if strings.HasPrefix(v.ID, "PICKLE-") {
			v.Title = strings.Replace(v.Title, "Model ", "Dataset ", 1)
			out = append(out, v)
		}
	}
	return out
}

// utf16Order recognises UTF-16 text (what Excel's "Unicode text" export writes) by its byte
// order mark or, without one, by the zero byte in every Latin character.
func utf16Order(p string) (unicode.Endianness, bool) {
	head, err := readHead(p, 4096)
	if err != nil || len(head) < 4 {
		return unicode.LittleEndian, false
	}
	switch {
	case bytes.HasPrefix(head, []byte{0xff, 0xfe}):
		return unicode.LittleEndian, head[2] != 0 || head[3] != 0
	case bytes.HasPrefix(head, []byte{0xfe, 0xff}):
		return unicode.BigEndian, true
	}
	if len(head) < 32 {
		return unicode.LittleEndian, false
	}
	var zero, text [2]int
	for i, b := range head[:len(head)&^1] {
		if b == 0 {
			zero[i&1]++
		} else if b >= 0x20 && b < 0x7f || b == '\t' || b == '\r' || b == '\n' {
			text[i&1]++
		}
	}
	half := len(head) / 2
	switch {
	case zero[1]*10 >= half*8 && text[0]*10 >= half*8:
		return unicode.LittleEndian, true
	case zero[0]*10 >= half*8 && text[1]*10 >= half*8:
		return unicode.BigEndian, true
	}
	return unicode.LittleEndian, false
}

// newDelimitedReader reads comma, tab, semicolon or pipe separated text, whichever the first
// lines use.
func newDelimitedReader(f io.Reader) *csv.Reader {
	br := bufio.NewReaderSize(f, sniffHeadSize)
	head, _ := br.Peek(sniffHeadSize)
	head = bytes.TrimPrefix(head, []byte("\ufeff"))
	lines := bytes.Split(head, []byte("\n"))
	if len(lines) > 1 {
		lines = lines[:len(lines)-1] // the last line may be cut off
	}
	delim := consistentDelimiter(lines)
	if delim == 0 {
		// Quoted or ragged rows: the header's most frequent delimiter
		delim = ','
		for _, d := range []byte{'\t', ';', '|'} {
			if bytes.Count(lines[0], []byte{d}) > bytes.Count(lines[0], []byte{delim}) {
				delim = d
			}
		}
	}
	r := csv.NewReader(br)
	r.Comma = rune(delim)
	return r
}

// Spreadsheet formulas. "=" always starts one. "+", "-" and "@" also start negative numbers,
// phone numbers, list items and user names, which are ordinary data, so they count only when a
// function call or a DDE command (cmd|' /C calc'!A0) follows.
var (
	formulaEqualsRe = regexp.MustCompile(`^=\s*[A-Za-z0-9_+\-@("'{\[$]`)
	formulaCallRe   = regexp.MustCompile(`^[+\-@][+\-@0-9.(*/^&]*[A-Za-z_][A-Za-z0-9_.]*\(`)
	formulaDDERe    = regexp.MustCompile(`^[+\-@=].*\|(?:\s*'[^']*'|[^|!]*)![$]?[A-Za-z]+[$]?[0-9]+`)
)

func isFormulaCell(cell string) bool {
	c := strings.TrimSpace(cell)
	return formulaEqualsRe.MatchString(c) || formulaCallRe.MatchString(c) || formulaDDERe.MatchString(c)
}
