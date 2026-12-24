package scanner

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"math/bits"
	"strconv"
	"strings"
)

// joblib stores numpy arrays inside the pickle stream. It pickles a NumpyArrayWrapper (shape,
// dtype, alignment), and its unpickler, having built that object, reads the array's bytes from
// the file before going on with the next opcode. To follow such a file the analysis needs the
// same facts, so it keeps a shadow of the unpickler's stack with just enough detail to size
// the array.

const (
	pickleMaxStack    = 1 << 20  // shadow stack entries kept
	pickleMaxRawBytes = 16 << 30 // array data skipped per file
	pickleMaxNested   = 20       // object arrays inside object arrays
	pickleForkBytes   = 64 << 10 // array data also read as opcodes
)

type pickleKind uint8

const (
	kindOther pickleKind = iota
	kindStr
	kindInt
	kindNone
	kindMark
	kindGlobal // s is module.name
	kindTuple
	kindDict
	kindObject // ref.class is the callable that made it
)

// pickleValue is a shadow stack entry: what is known about a value.
type pickleValue struct {
	kind pickleKind
	s    string
	n    int64
	ref  *pickleRef
}

// pickleRef holds what must be shared between copies of a value (the memo, DUP).
type pickleRef struct {
	class string
	items []pickleValue          // a tuple's items, or the arguments an object was made with
	attrs map[string]pickleValue // a dict's entries, or an object's attributes, named in wrapperAttrs
	state []pickleValue          // the tuple an object was BUILT with
}

var wrapperAttrs = map[string]bool{"shape": true, "dtype": true, "numpy_array_alignment_bytes": true}

func (p *pickleReader) push(v pickleValue) {
	if len(p.stack) >= pickleMaxStack {
		p.stack = append(p.stack[:0], p.stack[pickleMaxStack/2:]...)
	}
	p.stack = append(p.stack, v)
}

func (p *pickleReader) pop() pickleValue {
	if len(p.stack) == 0 {
		return pickleValue{}
	}
	v := p.stack[len(p.stack)-1]
	p.stack = p.stack[:len(p.stack)-1]
	return v
}

// popMark removes everything down to the last MARK and returns it. The result is only valid
// until the next push.
func (p *pickleReader) popMark() []pickleValue {
	i := len(p.stack) - 1
	for i >= 0 && p.stack[i].kind != kindMark {
		i--
	}
	items := p.stack[i+1:]
	p.stack = p.stack[:max(i, 0)]
	return items
}

func (p *pickleReader) pushTuple(items []pickleValue) {
	v := pickleValue{kind: kindTuple, n: int64(len(items)), ref: &pickleRef{}}
	if len(items) <= 64 {
		v.ref.items = append([]pickleValue(nil), items...)
	}
	p.push(v)
}

// setItems records key, value, key, value... on a dict.
func (p *pickleReader) setItems(d pickleValue, kv []pickleValue) {
	if d.kind != kindDict || p.plain {
		return
	}
	for i := 0; i+1 < len(kv); i += 2 {
		d.ref.set(kv[i], kv[i+1])
	}
}

func (r *pickleRef) set(k, v pickleValue) {
	if k.kind != kindStr || !wrapperAttrs[k.s] {
		return
	}
	if r.attrs == nil {
		r.attrs = map[string]pickleValue{}
	}
	r.attrs[k.s] = v
}

// makeObject pushes the result of calling callable with args.
func (p *pickleReader) makeObject(callable, args pickleValue) {
	ref := &pickleRef{}
	if callable.kind == kindGlobal {
		ref.class = callable.s
	}
	if args.kind == kindTuple {
		ref.items = args.ref.items
	}
	switch ref.class {
	case "copyreg._reconstructor", "copy_reg._reconstructor", "copyreg.__newobj__", "copy_reg.__newobj__", "copyreg.__newobj_ex__":
		// The object is of the class given as the first argument
		ref.class = ""
		if len(ref.items) > 0 && ref.items[0].kind == kindGlobal {
			ref.class, ref.items = ref.items[0].s, ref.items[1:]
		}
	}
	p.push(pickleValue{kind: kindObject, ref: ref})
}

// build applies state to the object on top of the stack, and follows joblib in reading the
// array of a NumpyArrayWrapper.
func (p *pickleReader) build(rep *pickleReport) error {
	state := p.pop()
	if len(p.stack) == 0 || p.plain {
		return nil
	}
	obj := p.stack[len(p.stack)-1]
	if obj.kind != kindObject {
		return nil
	}
	switch state.kind {
	case kindTuple:
		obj.ref.state = state.ref.items
	case kindDict:
		for k, v := range state.ref.attrs {
			obj.ref.set(pickleValue{kind: kindStr, s: k}, v)
		}
	}
	if !strings.HasSuffix(obj.ref.class, ".NumpyArrayWrapper") {
		return nil
	}
	p.stack[len(p.stack)-1] = pickleValue{} // replaced by the array
	return p.readArray(obj.ref.attrs, rep)
}

func (p *pickleReader) readArray(attrs map[string]pickleValue, rep *pickleReport) error {
	itemSize, hasObject, ok := dtypeSize(attrs["dtype"])
	if !ok {
		return errors.New("it holds a joblib array of a type this scanner cannot measure, so what follows the array was not examined")
	}

	// Plain pickle.load does not know about the array and goes on reading opcodes here. A file
	// can be made to mean one thing to joblib and another to pickle, so check that reading too.
	if err := p.readArrayAsOpcodes(rep, hasObject); err != nil {
		return err
	}

	if hasObject { // the array is a pickle of its own
		if p.nested >= pickleMaxNested {
			return errors.New("object arrays are nested too deeply")
		}
		stack, memo, next := p.stack, p.memo, p.nextMemo
		p.nested++
		inner := p.analyzeOne()
		p.nested--
		p.stack, p.memo, p.nextMemo = stack, memo, next
		proto := rep.Protocol
		rep.merge(inner)
		rep.Protocol = proto
		if inner.Truncated {
			return errPickleLimit
		}
		if inner.Err != "" {
			return errors.New("in an object array: " + inner.Err)
		}
		return nil
	}

	shape := attrs["shape"]
	if shape.kind != kindTuple || int(shape.n) != len(shape.ref.items) {
		return errors.New("it holds a joblib array of unknown shape")
	}
	size := itemSize
	for _, d := range shape.ref.items {
		if d.kind != kindInt || d.n < 0 {
			return errors.New("it holds a joblib array of unknown shape")
		}
		hi, lo := bits.Mul64(size, uint64(d.n))
		if hi != 0 || lo > math.MaxInt64 {
			return errors.New("it holds a joblib array of impossible size")
		}
		size = lo
	}
	switch a := attrs["numpy_array_alignment_bytes"]; a.kind {
	case kindOther, kindNone: // written by joblib before 1.2: no padding
		if _, set := attrs["numpy_array_alignment_bytes"]; set && a.kind == kindOther {
			return errors.New("it holds a joblib array of unknown alignment")
		}
	default:
		pad, err := p.byte()
		if err != nil {
			return err
		}
		size += uint64(pad)
	}
	return p.skipRaw(size)
}

// skipRaw discards array data, which does not count towards the opcode limit.
func (p *pickleReader) skipRaw(n uint64) error {
	if n > uint64(pickleMaxRawBytes-p.raw) {
		return errPickleLimit
	}
	p.raw += int64(n)
	for n > 0 {
		k := 1 << 30
		if n < uint64(k) {
			k = int(n)
		}
		if _, err := p.r.Discard(k); err != nil {
			return err
		}
		n -= uint64(k)
	}
	return nil
}

func (p *pickleReader) readArrayAsOpcodes(rep *pickleReport, hasObject bool) error {
	head, _ := p.r.Peek(pickleForkBytes)
	if len(head) == 0 || !bytes.ContainsRune([]byte(pickleOpcodes), rune(head[0])) && head[0] < 0x80 {
		return nil // the usual case: joblib's padding length is not an opcode
	}
	fork := &pickleReader{r: bufio.NewReader(bytes.NewReader(head)), limit: p.limit, ops: p.ops, plain: true,
		stack: append([]pickleValue(nil), p.stack[max(0, len(p.stack)-256):]...), memo: map[uint64]pickleValue{}, parent: p.memo, nextMemo: p.nextMemo}
	var got pickleReport
	fork.run(&got)
	p.ops = fork.ops
	if got.dangerous() {
		for _, g := range got.Globals {
			if classifyPickleGlobal(g) == pickleDangerous {
				rep.addGlobal(g)
			}
		}
		return nil
	}
	if !hasObject && len(head) == pickleForkBytes && fork.read == int64(len(head)) {
		return errors.New("array data that is also a valid opcode stream")
	}
	return nil
}

// pickleOpcodes are the opcodes below 0x80.
const pickleOpcodes = "(.012FIJKLMNPQRSTUVXabcdeghijlopqrstu)]}BCG"

// dtypeSize sizes one element of a numpy dtype pickled the way numpy does it:
// dtype("f8", False, True), then BUILD with (version, byte order, ..., item size, alignment, flags).
func dtypeSize(d pickleValue) (size uint64, hasObject, ok bool) {
	if d.kind != kindObject || d.ref.class != "numpy.dtype" || len(d.ref.items) == 0 || d.ref.items[0].kind != kindStr {
		return 0, false, false
	}
	code := strings.TrimLeft(d.ref.items[0].s, "<>|=")
	if code == "" {
		return 0, false, false
	}
	kind := code[0]
	if kind == 'O' {
		return 8, true, true
	}
	n, err := strconv.ParseUint(code[1:], 10, 31)
	if err != nil {
		return 0, false, false
	}
	st := d.ref.state
	switch kind {
	case 'b', 'i', 'u', 'f', 'c', 'M', 'm':
		if n == 0 || n > 64 {
			return 0, false, false
		}
	case 'U':
		n *= 4
		fallthrough
	case 'S', 'a', 'V':
		if len(st) > 5 && st[5].kind == kindInt && st[5].n >= 0 {
			n = uint64(st[5].n)
		}
	default:
		return 0, false, false
	}
	if len(st) > 7 {
		if st[7].kind != kindInt {
			return 0, false, false
		}
		hasObject = st[7].n&1 != 0 // NPY_ITEM_REFCOUNT: a structure with object fields
	}
	return n, hasObject, true
}

// littleEndianInt decodes the two's complement integer of a LONG1 opcode.
func littleEndianInt(b []byte) pickleValue {
	if len(b) > 8 {
		return pickleValue{}
	}
	var u uint64
	for i, c := range b {
		u |= uint64(c) << (8 * i)
	}
	if len(b) > 0 && len(b) < 8 && b[len(b)-1]&0x80 != 0 {
		u |= ^uint64(0) << (8 * len(b))
	}
	return pickleValue{kind: kindInt, n: int64(u)}
}

func textInt(s string) pickleValue {
	n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(s), "L"), 10, 64)
	if err != nil {
		return pickleValue{}
	}
	return pickleValue{kind: kindInt, n: n}
}
