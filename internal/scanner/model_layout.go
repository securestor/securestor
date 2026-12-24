package scanner

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

// safetensorsBits is the size of one element by dtype. A dtype missing here is not measured.
var safetensorsBits = map[string]uint64{
	"BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "U16": 16, "I16": 16, "F16": 16, "BF16": 16,
	"U32": 32, "I32": 32, "F32": 32, "U64": 64, "I64": 64, "F64": 64, "C64": 64, "F4": 4,
}

// tensorBytes is the size of a tensor whose elements take size/per bytes each. ok is false for
// a negative or overflowing shape, or one that ends inside a byte or block.
func tensorBytes(size, per uint64, shape []int64) (uint64, bool) {
	total := size
	for _, d := range shape {
		if d < 0 {
			return 0, false
		}
		hi, lo := bits.Mul64(total, uint64(d))
		if hi != 0 {
			return 0, false
		}
		total = lo
	}
	return total / per, total%per == 0
}

// ggmlBlocks gives, by ggml type, the elements in a block and the block's bytes. A type missing
// here (the IQ and ternary ones) is not measured.
var ggmlBlocks = map[uint32][2]uint64{
	0: {1, 4}, 1: {1, 2}, 2: {32, 18}, 3: {32, 20}, 6: {32, 22}, 7: {32, 24}, 8: {32, 34},
	10: {256, 84}, 11: {256, 110}, 12: {256, 144}, 13: {256, 176}, 14: {256, 210},
	24: {1, 1}, 25: {1, 2}, 26: {1, 4}, 27: {1, 8}, 28: {1, 8}, 30: {1, 2},
}

const (
	ggufMaxHeader = 2 << 30 // metadata and tensor list; tokenizers take tens of MB
	ggufMaxDepth  = 4       // arrays of arrays
)

// ggufReader reads a GGUF file's structure, counting bytes.
type ggufReader struct {
	r       *bufio.Reader
	pos     uint64
	version uint32
	// bigEndian: the version, 1-3, reads as a huge number in the other byte order.
	bigEndian bool
}

func (g *ggufReader) uint(size int) (uint64, error) {
	b := make([]byte, size)
	if _, err := io.ReadFull(g.r, b); err != nil {
		return 0, errGGUFShort
	}
	g.pos += uint64(size)
	var v uint64
	for i, c := range b {
		if g.bigEndian {
			v = v<<8 | uint64(c)
		} else {
			v |= uint64(c) << (8 * i)
		}
	}
	return v, nil
}

var errGGUFShort = errors.New("the file ends inside its header")

func (g *ggufReader) skip(n uint64) error {
	if n > ggufMaxHeader || g.pos+n > ggufMaxHeader {
		return fmt.Errorf("a header field of %d bytes is impossibly large", n)
	}
	d, err := g.r.Discard(int(n))
	g.pos += uint64(d)
	if err != nil {
		return errGGUFShort
	}
	return nil
}

// length reads a count or string length, 32 bits wide in version 1.
func (g *ggufReader) length() (uint64, error) {
	if g.version == 1 {
		return g.uint(4)
	}
	return g.uint(8)
}

func (g *ggufReader) str() (string, error) {
	n, err := g.length()
	if err != nil {
		return "", err
	}
	if n > 1<<16 { // names are short; only values are long
		return "", fmt.Errorf("a name of %d bytes is impossibly long", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(g.r, b); err != nil {
		return "", errGGUFShort
	}
	g.pos += n
	return string(b), nil
}

var ggufScalars = map[uint64]int{0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

// value skips a metadata value, returning it when it is an unsigned 32-bit number.
func (g *ggufReader) value(typ uint64, depth int) (uint64, error) {
	if size, ok := ggufScalars[typ]; ok {
		return g.uint(size)
	}
	switch typ {
	case 8: // string
		n, err := g.length()
		if err != nil {
			return 0, err
		}
		return 0, g.skip(n)
	case 9: // array
		if depth >= ggufMaxDepth {
			return 0, errors.New("metadata arrays are nested too deeply")
		}
		elem, err := g.uint(4)
		if err != nil {
			return 0, err
		}
		n, err := g.length()
		if err != nil {
			return 0, err
		}
		if size, ok := ggufScalars[elem]; ok {
			if n > ggufMaxHeader {
				return 0, fmt.Errorf("a metadata array of %d elements is impossibly large", n)
			}
			return 0, g.skip(n * uint64(size))
		}
		for ; n > 0; n-- {
			if _, err := g.value(elem, depth+1); err != nil {
				return 0, err
			}
			if g.pos > ggufMaxHeader {
				return 0, errors.New("the header is impossibly large")
			}
		}
		return 0, nil
	}
	return 0, fmt.Errorf("unknown metadata type %d", typ)
}

// checkGGUFHeader validates a GGUF file's metadata and tensor list, and that the tensors lie
// inside the file when its size is known.
func (s *AIModelScanner) checkGGUFHeader(m *modelScan, r io.Reader, size int64, name string) {
	if err := ggufLayout(r, size); err != nil {
		m.add(Vulnerability{ID: "MODEL-INTEGRITY-002", Severity: "HIGH", Package: name, Title: "Invalid GGUF file",
			Description: "The GGUF file is damaged or malformed: " + err.Error() + ". Values like these have been used to exploit GGUF parsers (heap overflows in llama.cpp). Do not load this file.",
			References:  []string{"https://github.com/ggerganov/llama.cpp/security/advisories"}})
	}
}

func ggufLayout(r io.Reader, size int64) error {
	g := &ggufReader{r: bufio.NewReaderSize(r, 1<<20)}
	head, err := g.r.Peek(8)
	if err != nil {
		return errGGUFShort
	}
	if string(head[:4]) != "GGUF" {
		return errors.New("it does not start with the GGUF signature")
	}
	g.version = binary.LittleEndian.Uint32(head[4:])
	if v := binary.BigEndian.Uint32(head[4:]); g.version > 0xffff && v <= 3 {
		g.version, g.bigEndian = v, true
	}
	_ = g.skip(8)
	if g.version < 1 || g.version > 3 {
		return fmt.Errorf("it declares version %d", g.version)
	}
	tensors, err := g.length()
	if err != nil {
		return err
	}
	kvs, err := g.length()
	if err != nil {
		return err
	}
	if tensors > 1<<24 || kvs > 1<<24 {
		return fmt.Errorf("it declares %d tensors and %d metadata entries", tensors, kvs)
	}
	align := uint64(32)
	for ; kvs > 0; kvs-- {
		key, err := g.str()
		if err != nil {
			return err
		}
		typ, err := g.uint(4)
		if err != nil {
			return err
		}
		v, err := g.value(typ, 0)
		if err != nil {
			return fmt.Errorf("metadata entry %q: %w", key, err)
		}
		if key == "general.alignment" && typ == 4 {
			if v == 0 || v > 1<<30 {
				return fmt.Errorf("it declares an alignment of %d", v)
			}
			align = v
		}
	}
	var end uint64 // of the tensor data that must be there
	for ; tensors > 0; tensors-- {
		tn, err := g.str()
		if err != nil {
			return err
		}
		dims, err := g.uint(4)
		if err != nil {
			return err
		}
		if dims > 8 {
			return fmt.Errorf("tensor %q has %d dimensions", tn, dims)
		}
		shape := make([]int64, dims)
		for i := range shape {
			d, err := g.length()
			if err != nil {
				return err
			}
			shape[i] = int64(d)
		}
		typ, err := g.uint(4)
		if err != nil {
			return err
		}
		offset, err := g.uint(8)
		if err != nil {
			return err
		}
		n, ok := uint64(0), true
		if b, known := ggmlBlocks[uint32(typ)]; known {
			n, ok = tensorBytes(b[1], b[0], shape)
		} else {
			_, ok = tensorBytes(1, 1, shape)
		}
		if !ok {
			return fmt.Errorf("tensor %q has an impossible shape %v", tn, shape)
		}
		if offset+n < offset {
			return fmt.Errorf("tensor %q points outside the file", tn)
		}
		end = max(end, offset+n)
	}
	if size > 0 && end > 0 {
		start := (g.pos + align - 1) / align * align
		if start+end < end || start+end > uint64(size) {
			return fmt.Errorf("its tensors need %d bytes of data and the file has %d: it is cut short", end, max(0, size-int64(start)))
		}
	}
	return nil
}
