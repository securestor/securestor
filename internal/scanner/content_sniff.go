package scanner

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path"
	"strings"
	"unicode/utf8"
)

// The scan pipeline hands scanners a temp file named artifact-<id>-<scan>, without the
// uploaded file's extension. Content scanners therefore identify formats from the original
// filename in the scan metadata, when there is one, and from the file's leading bytes.

// Content formats recognised by sniffFormat.
const (
	formatUnknown     = "unknown"
	formatPickle      = "pickle"
	formatZip         = "zip"
	formatTar         = "tar"
	formatGzip        = "gzip"
	formatSafetensors = "safetensors"
	formatGGUF        = "gguf"
	formatHDF5        = "hdf5"
	formatNumpy       = "npy"
	formatONNX        = "onnx"
	formatTFLite      = "tflite"
	formatParquet     = "parquet"
	formatArrow       = "arrow"
	formatJSON        = "json"
	formatJSONL       = "jsonl"
	formatCSV         = "csv"
	formatText        = "text"
)

// sniffHeadSize is how much of a file sniffFormat reads.
const sniffHeadSize = 64 << 10

// originalFilename returns the uploaded file's name from the scan metadata, or "".
func originalFilename(metadata map[string]interface{}) string {
	for _, k := range []string{"original_filename", "filename", "file_name"} {
		if v, ok := metadata[k].(string); ok && v != "" {
			return path.Base(strings.ReplaceAll(v, "\\", "/"))
		}
	}
	return ""
}

// lowerExt returns the lower-case extension of name, treating .tar.gz as one extension.
func lowerExt(name string) string {
	n := strings.ToLower(name)
	for _, e := range []string{".tar.gz", ".tar.bz2", ".tar.xz"} {
		if strings.HasSuffix(n, e) {
			return e
		}
	}
	return path.Ext(n)
}

var extFormats = map[string]string{
	".pkl": formatPickle, ".pickle": formatPickle, ".joblib": formatPickle, ".dill": formatPickle,
	".pt": formatZip, ".pth": formatZip, ".bin": formatUnknown, ".ckpt": formatZip,
	".zip": formatZip, ".npz": formatZip, ".keras": formatZip, ".nemo": formatTar,
	".tar": formatTar, ".tgz": formatGzip, ".tar.gz": formatGzip, ".gz": formatGzip,
	".safetensors": formatSafetensors, ".gguf": formatGGUF, ".ggml": formatGGUF,
	".h5": formatHDF5, ".hdf5": formatHDF5, ".npy": formatNumpy,
	".onnx": formatONNX, ".tflite": formatTFLite,
	".parquet": formatParquet, ".arrow": formatArrow, ".feather": formatArrow,
	".json": formatJSON, ".jsonl": formatJSONL, ".ndjson": formatJSONL,
	".csv": formatCSV, ".tsv": formatCSV, ".txt": formatText,
}

// sniffFormat identifies the content format of the file at p. The leading bytes decide
// whenever they carry a signature, so a renamed file is still recognised; the original
// filename decides only for formats without one (ONNX, CSV, JSON lines).
func sniffFormat(p, original string) string {
	f, err := os.Open(p)
	if err != nil {
		return formatUnknown
	}
	defer f.Close()
	head := make([]byte, sniffHeadSize)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	var size int64
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	return sniffBytes(head, size, original)
}

// sniffBytes is sniffFormat on a file's leading bytes and total size.
func sniffBytes(head []byte, size int64, original string) string {
	if byMagic := magicFormat(head, size); byMagic != formatUnknown {
		return byMagic
	}
	if f, ok := extFormats[lowerExt(original)]; ok && f != formatUnknown {
		// Signature formats were ruled out above; keep the name's answer only for formats
		// that have no signature.
		switch f {
		case formatONNX, formatCSV, formatJSON, formatJSONL, formatText:
			return f
		case formatPickle, formatSafetensors, formatGGUF:
			// A loader goes by the name, so a file called .pkl that starts with an unusual
			// opcode is unpickled all the same, and a header too broken to recognise is
			// reported as such instead of passing as an unknown file.
			return f
		}
	}
	return textFormat(head)
}

func magicFormat(head []byte, size int64) string {
	switch {
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("PK\x03\x04")),
		len(head) >= 4 && bytes.Equal(head[:4], []byte("PK\x05\x06")):
		return formatZip
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		return formatGzip
	case len(head) >= 262 && bytes.Equal(head[257:262], []byte("ustar")):
		return formatTar
	case len(head) >= 8 && bytes.Equal(head[:8], []byte("\x89HDF\r\n\x1a\n")):
		return formatHDF5
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("GGUF")):
		return formatGGUF
	case len(head) >= 6 && bytes.Equal(head[:6], []byte("\x93NUMPY")):
		return formatNumpy
	case len(head) >= 4 && bytes.Equal(head[:4], []byte("PAR1")):
		return formatParquet
	case len(head) >= 6 && bytes.Equal(head[:6], []byte("ARROW1")):
		return formatArrow
	case len(head) >= 8 && bytes.Equal(head[4:8], []byte("TFL3")):
		return formatTFLite
	case isSafetensorsHeader(head, size):
		return formatSafetensors
	case len(head) >= 2 && head[0] == 0x80 && head[1] >= 2 && head[1] <= 5:
		// PROTO opcode: pickle protocol 2-5.
		return formatPickle
	case len(head) >= 2 && (head[0] == '(' || head[0] == 'c' || head[0] == ']' || head[0] == '}') && looksLikeProtocol0Pickle(head):
		return formatPickle
	}
	return compressedFormat(head)
}

// isSafetensorsHeader reports whether head starts with a safetensors header: a little-endian
// uint64 length followed by a JSON object of that length that fits in the file.
func isSafetensorsHeader(head []byte, size int64) bool {
	if len(head) < 10 {
		return false
	}
	n := binary.LittleEndian.Uint64(head[:8])
	if n < 2 || n > safetensorsMaxHeader || (size > 0 && int64(n)+8 > size) {
		return false
	}
	return head[8] == '{'
}

// looksLikeProtocol0Pickle recognises text pickles (protocol 0/1), which start with an
// opcode and end with STOP. Only the start is available, so require a GLOBAL or MARK opcode
// pattern that plain text rarely has.
func looksLikeProtocol0Pickle(head []byte) bool {
	// Text that merely starts like one ("category\nfoo\n") does not parse as opcodes.
	rep := analyzePickle(bytes.NewReader(head))
	if rep.Err != "" && !rep.dangerous() && len(head) < sniffHeadSize {
		return false
	}
	if head[0] == 'c' {
		// GLOBAL: "c<module>\n<name>\n"
		nl := bytes.IndexByte(head, '\n')
		return nl > 1 && nl < 128 && !bytes.ContainsAny(head[1:nl], " \t,;")
	}
	return len(head) > 2 && (head[1] == 'c' || head[1] == '(' || head[1] == 'V' || head[1] == 'S')
}

// textFormat classifies text content: JSON, JSON lines, CSV or plain text.
func textFormat(head []byte) string {
	if len(head) == 0 || !utf8.Valid(trimIncompleteRune(head)) || bytes.IndexByte(head, 0) >= 0 {
		return formatUnknown
	}
	trimmed := bytes.TrimLeft(head, " \t\r\n\ufeff")
	lines := bytes.Split(trimmed, []byte("\n"))
	if len(lines) > 1 && len(lines[len(lines)-1]) > 0 && len(head) == sniffHeadSize {
		lines = lines[:len(lines)-1] // the last line may be cut off
	}
	if len(trimmed) > 0 && trimmed[0] == '{' {
		jsonLines := 0
		for _, l := range lines {
			l = bytes.TrimSpace(l)
			if len(l) == 0 {
				continue
			}
			if l[0] != '{' || l[len(l)-1] != '}' {
				return formatJSON
			}
			jsonLines++
		}
		if jsonLines > 1 {
			return formatJSONL
		}
		return formatJSON
	}
	if len(trimmed) > 0 && trimmed[0] == '[' {
		return formatJSON
	}
	if delimitedConsistently(lines) {
		return formatCSV
	}
	return formatText
}

// delimitedConsistently reports whether the lines look like delimited rows.
func delimitedConsistently(lines [][]byte) bool { return consistentDelimiter(lines) != 0 }

// consistentDelimiter returns the delimiter that splits at least two lines into the same
// number (>1) of fields, or 0.
func consistentDelimiter(lines [][]byte) byte {
	for _, d := range []byte{',', '\t', ';', '|'} {
		want, rows := -1, 0
		ok := true
		for _, l := range lines {
			l = bytes.TrimRight(l, "\r")
			if len(l) == 0 {
				continue
			}
			c := bytes.Count(l, []byte{d}) + 1
			if want == -1 {
				want = c
			}
			if c != want {
				ok = false
				break
			}
			rows++
			if rows >= 20 {
				break
			}
		}
		if ok && want > 1 && rows >= 2 {
			return d
		}
	}
	return 0
}

// trimIncompleteRune drops a UTF-8 sequence cut off at the end of b.
func trimIncompleteRune(b []byte) []byte {
	for i := 0; i < utf8.UTFMax && i < len(b); i++ {
		if utf8.Valid(b[:len(b)-i]) {
			return b[:len(b)-i]
		}
	}
	return b
}
