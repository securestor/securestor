package scanner

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// A pickle is a program for a stack machine: loading one runs it, and GLOBAL/STACK_GLOBAL
// opcodes import any Python callable that REDUCE then calls. That is how a model file runs
// code on the machine that loads it. analyzePickle walks the opcode stream, without
// executing anything, and reports which callables the pickle imports and calls.

// Bounds so a hostile pickle cannot exhaust the scanner.
const (
	pickleMaxBytes   = 512 << 20 // opcode stream read per pickle; tensor data lives outside it
	pickleMaxOpcodes = 50_000_000
	pickleMaxString  = 16 << 20 // largest string argument kept (others are skipped)
	pickleMaxMemo    = 1 << 20  // memo entries tracked
	pickleMaxGlobals = 4096     // distinct imports recorded
)

// pickleGlobal is one callable a pickle imports.
type pickleGlobal struct {
	Module string
	Name   string
}

func (g pickleGlobal) String() string { return g.Module + "." + g.Name }

// pickleReport is what analyzePickle found in one pickle.
type pickleReport struct {
	Globals   []pickleGlobal // distinct imports, in first-seen order
	Reduces   int            // REDUCE/BUILD/NEWOBJ/INST/OBJ calls
	Protocol  int
	Truncated bool   // stopped at a bound before STOP
	Err       string // malformed opcode stream
	// ExtensionCodes counts EXT1/2/4 opcodes: imports through copyreg's extension registry,
	// whose targets cannot be known from the file.
	ExtensionCodes int

	seen map[pickleGlobal]bool
}

func (r *pickleReport) addGlobal(g pickleGlobal) {
	if r.seen == nil {
		r.seen = map[pickleGlobal]bool{}
	}
	// A dangerous import is kept even when the list is full
	if !r.seen[g] && (len(r.Globals) < pickleMaxGlobals || len(r.Globals) < 2*pickleMaxGlobals && classifyPickleGlobal(g) == pickleDangerous) {
		r.seen[g] = true
		r.Globals = append(r.Globals, g)
	}
}

// pickleVerdict classifies an import.
type pickleVerdict int

const (
	pickleSafe pickleVerdict = iota
	pickleUnknown
	pickleDangerous
)

// dangerousPickleModules are modules any import from which can run code or reach the system.
var dangerousPickleModules = map[string]bool{
	"os": true, "posix": true, "nt": true, "subprocess": true, "sys": true, "socket": true,
	"shutil": true, "runpy": true, "pty": true, "webbrowser": true, "platform": true,
	"importlib": true, "imp": true, "code": true, "codeop": true, "ctypes": true, "cffi": true,
	"marshal": true, "pickle": true, "_pickle": true, "cPickle": true, "dill": true, "shelve": true,
	"commands": true, "popen2": true, "multiprocessing": true, "asyncio": true, "threading": true,
	"_thread": true, "signal": true, "pdb": true, "bdb": true, "trace": true, "timeit": true,
	"profile": true, "cProfile": true, "pydoc": true, "tempfile": true, "glob": true, "io": true,
	"_io": true, "pathlib": true, "fileinput": true, "zipimport": true, "pkgutil": true,
	"http": true, "httplib": true, "urllib": true, "urllib2": true, "urllib3": true,
	"requests": true, "httpx": true, "aiohttp": true, "ftplib": true, "smtplib": true,
	"telnetlib": true, "xmlrpc": true, "paramiko": true, "venv": true, "ensurepip": true,
	"distutils": true, "setuptools": true, "pip": true, "types": true, "inspect": true,
	"gc": true, "linecache": true, "builtins.__import__": true,
}

// dangerousPickleNames are individual callables that run code wherever they live.
var dangerousPickleNames = map[string]bool{
	"builtins.eval": true, "builtins.exec": true, "builtins.compile": true, "builtins.open": true,
	"builtins.__import__": true, "builtins.getattr": true, "builtins.setattr": true,
	"builtins.delattr": true, "builtins.globals": true, "builtins.locals": true,
	"builtins.vars": true, "builtins.input": true, "builtins.breakpoint": true,
	"builtins.memoryview": true, "builtins.help": true, "builtins.exit": true, "builtins.quit": true,
	"__builtin__.eval": true, "__builtin__.exec": true, "__builtin__.execfile": true,
	"__builtin__.compile": true, "__builtin__.open": true, "__builtin__.file": true,
	"__builtin__.__import__": true, "__builtin__.getattr": true, "__builtin__.apply": true,
	"__builtin__.input": true, "__builtin__.raw_input": true, "__builtin__.reload": true,
	"operator.attrgetter": true, "operator.methodcaller": true, "operator.itemgetter": false,
	"functools.partial": true, "functools.reduce": true,
	"numpy.testing._private.utils.runstring": true, "numpy.load": true,
	"torch.load": true, "torch.hub.load": true, "torch.hub.load_state_dict_from_url": true,
	"torch.serialization.load": true, "torch._C._jit_set_profiling_executor": true,
	"torch.jit.load": true, "torch.package.PackageImporter": true,
	"joblib.load": true, "keras.models.load_model": true, "tensorflow.keras.models.load_model": true,
	"pandas.read_pickle": true, "pandas.io.pickle.read_pickle": true,
	"_codecs.encode": false, // used legitimately by numpy pickles for byte strings
}

// safePickleGlobals are imports that ordinary model and data pickles use to rebuild tensors,
// arrays and containers. Matching is by exact name or by module prefix ending in ".".
var safePickleGlobals = []string{
	"collections.OrderedDict", "collections.defaultdict", "collections.deque", "collections.Counter",
	"builtins.set", "builtins.frozenset", "builtins.slice", "builtins.range", "builtins.bytearray",
	"builtins.complex", "builtins.dict", "builtins.list", "builtins.tuple", "builtins.int",
	"builtins.float", "builtins.str", "builtins.bytes", "builtins.bool", "builtins.object",
	"__builtin__.set", "__builtin__.frozenset", "__builtin__.slice", "__builtin__.object",
	"__builtin__.complex", "__builtin__.bytearray", "copy_reg._reconstructor", "copyreg._reconstructor",
	"copyreg.__newobj__", "copyreg.__newobj_ex__", "_codecs.encode", "datetime.", "decimal.Decimal",
	"uuid.UUID", "fractions.Fraction",
	"torch._utils.", "torch.storage._load_from_bytes", "torch._tensor._rebuild_from_type_v2",
	"torch.FloatStorage", "torch.DoubleStorage", "torch.HalfStorage", "torch.BFloat16Storage",
	"torch.LongStorage", "torch.IntStorage", "torch.ShortStorage", "torch.CharStorage",
	"torch.ByteStorage", "torch.BoolStorage", "torch.ComplexFloatStorage", "torch.ComplexDoubleStorage",
	"torch.QInt8Storage", "torch.QUInt8Storage", "torch.QInt32Storage", "torch.UntypedStorage",
	"torch.Size", "torch.device", "torch.dtype", "torch.float32", "torch.float16", "torch.bfloat16",
	"torch.int64", "torch.int32", "torch.uint8", "torch.bool", "torch.nn.parameter.Parameter",
	"torch.nn.modules.", "torch.nn.utils.", "torch.nn.parameter.", "torch.optim.",
	"torch.quantization.", "torch.ao.", "torch.distributions.", "torch.Tensor", "torch.tensor",
	"torch.serialization._get_layout", "torch.per_tensor_affine", "torch.memory_format",
	"numpy.core.multiarray._reconstruct", "numpy.core.multiarray.scalar", "numpy._core.multiarray.",
	"numpy.ndarray", "numpy.dtype", "numpy.dtypes.", "numpy.core.numeric._frombuffer",
	"numpy.random._pickle.", "numpy.ma.core._mareconstruct", "numpy.float64", "numpy.float32",
	"numpy.int64", "numpy.int32", "numpy.bool_",
	"sklearn.", "scipy.sparse.", "scipy.stats._distn_infrastructure.", "xgboost.", "lightgbm.",
	"catboost.", "pandas.core.", "pandas._libs.", "transformers.", "tokenizers.", "sentencepiece.",
	"pytorch_lightning.", "lightning.", "timm.", "torchvision.", "torchaudio.", "accelerate.",
	"peft.", "safetensors.", "joblib.numpy_pickle.", "argparse.Namespace", "pathlib.PosixPath",
	"pathlib.WindowsPath", "omegaconf.", "typing.", "enum.", "re._compile",
}

// classifyPickleGlobal decides whether importing g in a pickle is safe, unknown or dangerous.
func classifyPickleGlobal(g pickleGlobal) pickleVerdict {
	full := g.String()
	if v, ok := dangerousPickleNames[full]; ok {
		if v {
			return pickleDangerous
		}
		return pickleSafe
	}
	root := g.Module
	if i := strings.IndexByte(root, '.'); i >= 0 {
		root = root[:i]
	}
	if dangerousPickleModules[root] || dangerousPickleModules[g.Module] {
		// pathlib paths are plain values, everything else in these modules reaches the system.
		if full == "pathlib.PosixPath" || full == "pathlib.WindowsPath" || full == "pathlib.PurePosixPath" || full == "pathlib.PureWindowsPath" {
			return pickleSafe
		}
		return pickleDangerous
	}
	if strings.HasPrefix(g.Name, "__") && g.Name != "__newobj__" && g.Name != "__newobj_ex__" {
		// Dunder access such as __getattribute__ or __globals__ is how gadget chains escape.
		return pickleDangerous
	}
	for _, s := range safePickleGlobals {
		if full == s || (strings.HasSuffix(s, ".") && strings.HasPrefix(full, s)) {
			return pickleSafe
		}
	}
	return pickleUnknown
}

// pickleReader tracks the state analyzePickle needs: a shadow of the unpickler's stack (for
// STACK_GLOBAL, whose module and name come from it, and for joblib's arrays) and the memo.
type pickleReader struct {
	r        *bufio.Reader
	read     int64
	limit    int64
	raw      int64 // array data skipped
	stack    []pickleValue
	memo     map[uint64]pickleValue
	parent   map[uint64]pickleValue // the memo a fork started from
	nextMemo uint64
	ops      int  // opcodes read, over all the pickles in the file
	nested   int  // object arrays open inside each other
	plain    bool // follow pickle.load, which does not know joblib's arrays
}

func (p *pickleReader) byte() (byte, error) {
	if p.read >= p.limit {
		return 0, errPickleLimit
	}
	b, err := p.r.ReadByte()
	if err == nil {
		p.read++
	}
	return b, err
}

func (p *pickleReader) n(k int) ([]byte, error) {
	if int64(k) > p.limit-p.read {
		return nil, errPickleLimit
	}
	buf := make([]byte, k)
	if _, err := io.ReadFull(p.r, buf); err != nil {
		return nil, err
	}
	p.read += int64(k)
	return buf, nil
}

// skip discards k bytes (large binary payloads are never kept).
func (p *pickleReader) skip(k uint64) error {
	if k > uint64(p.limit-p.read) {
		return errPickleLimit
	}
	d, err := p.r.Discard(int(k))
	p.read += int64(d)
	return err
}

func (p *pickleReader) line() (string, error) {
	var sb strings.Builder
	for {
		b, err := p.byte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return sb.String(), nil
		}
		if sb.Len() >= 4096 {
			return "", errors.New("pickle text argument too long")
		}
		sb.WriteByte(b)
	}
}

func (p *pickleReader) uint(k int) (uint64, error) {
	b, err := p.n(k)
	if err != nil {
		return 0, err
	}
	switch k {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(binary.LittleEndian.Uint16(b)), nil
	case 4:
		return uint64(binary.LittleEndian.Uint32(b)), nil
	default:
		return binary.LittleEndian.Uint64(b), nil
	}
}

// str reads a length-prefixed string: kept when short, skipped otherwise.
func (p *pickleReader) str(lenBytes int) error {
	n, err := p.uint(lenBytes)
	if err != nil {
		return err
	}
	if n > pickleMaxString {
		p.push(pickleValue{})
		return p.skip(n)
	}
	b, err := p.n(int(n))
	if err != nil {
		return err
	}
	p.push(pickleValue{kind: kindStr, s: string(b)})
	return nil
}

var errPickleLimit = errors.New("pickle exceeds the analysis limits")

// analyzePickle reads the pickles in r, one after another: PyTorch's pre-1.6 format holds
// five, with the model in the fourth, and any program may call pickle.load repeatedly.
//
// What follows the last pickle can be raw data (that PyTorch format stores tensors there), so
// later bytes count as a pickle only if they parse to a STOP opcode, start with PROTO and
// import something, or import something dangerous before they stop parsing.
func analyzePickle(r io.Reader) pickleReport {
	p := &pickleReader{r: bufio.NewReaderSize(r, 64<<10), limit: pickleMaxBytes}
	rep := p.analyzeOne()
	for rep.Err == "" && !rep.Truncated {
		head, _ := p.r.Peek(2)
		if len(head) == 0 {
			break
		}
		proto := len(head) == 2 && head[0] == 0x80 && head[1] <= 5
		next := p.analyzeOne()
		clean := next.Err == "" && !next.Truncated
		// PROTO alone proves nothing: a tensor of 640 elements is stored as 80 02 00 ...
		if !clean && !next.dangerous() && !(proto && (len(next.Globals) > 0 || next.Truncated)) {
			break
		}
		rep.merge(next)
	}
	return rep
}

func (r *pickleReport) dangerous() bool {
	for _, g := range r.Globals {
		if classifyPickleGlobal(g) == pickleDangerous {
			return true
		}
	}
	return false
}

// merge adds a later pickle of the same file.
func (r *pickleReport) merge(next pickleReport) {
	for _, g := range next.Globals {
		r.addGlobal(g)
	}
	r.Reduces += next.Reduces
	r.ExtensionCodes += next.ExtensionCodes
	r.Protocol = max(r.Protocol, next.Protocol)
	r.Err, r.Truncated = next.Err, next.Truncated
}

// analyzeOne reads one pickle, up to its STOP opcode.
func (p *pickleReader) analyzeOne() pickleReport {
	p.stack, p.memo, p.nextMemo = nil, map[uint64]pickleValue{}, 0
	var rep pickleReport
	p.run(&rep)
	return rep
}

func (p *pickleReader) run(rep *pickleReport) {
	addGlobal := func(module, name string) pickleValue {
		g := pickleGlobal{Module: strings.TrimSpace(module), Name: strings.TrimSpace(name)}
		rep.addGlobal(g)
		return pickleValue{kind: kindGlobal, s: g.String()}
	}
	other := pickleValue{}
	for ; ; p.ops++ {
		if p.ops >= pickleMaxOpcodes {
			rep.Truncated = true
			return
		}
		op, err := p.byte()
		if err != nil {
			if errors.Is(err, errPickleLimit) {
				rep.Truncated = true
			} else {
				rep.Err = "pickle ends before its STOP opcode"
			}
			return
		}
		var e error
		switch op {
		case 0x80: // PROTO
			var v uint64
			v, e = p.uint(1)
			rep.Protocol = int(v)
		case 0x95: // FRAME
			_, e = p.uint(8)
		case '.': // STOP
			return
		case 'c', 'i': // GLOBAL, INST: module\nname\n
			var mod, name string
			if mod, e = p.line(); e == nil {
				if name, e = p.line(); e == nil {
					g := addGlobal(mod, name)
					if op == 'i' {
						rep.Reduces++
						p.pushTuple(p.popMark())
						p.makeObject(g, p.pop())
					} else {
						p.push(g)
					}
				}
			}
		case 0x93: // STACK_GLOBAL
			name, mod := p.pop(), p.pop()
			if name.kind == kindStr && mod.kind == kindStr {
				p.push(addGlobal(mod.s, name.s))
			} else {
				// The import is built at load time from values this analysis cannot resolve.
				addGlobal("<dynamic>", "<stack_global>")
				p.push(other)
			}
		case 'R', 0x81: // REDUCE, NEWOBJ
			rep.Reduces++
			args := p.pop()
			p.makeObject(p.pop(), args)
		case 0x92: // NEWOBJ_EX
			rep.Reduces++
			p.pop()
			args := p.pop()
			p.makeObject(p.pop(), args)
		case 'o': // OBJ
			rep.Reduces++
			items := p.popMark()
			callable := other
			if len(items) > 0 {
				callable, items = items[0], items[1:]
			}
			p.pushTuple(items)
			p.makeObject(callable, p.pop())
		case 'b': // BUILD
			rep.Reduces++
			e = p.build(rep)
		case 0x82: // EXT1
			_, e = p.uint(1)
			rep.ExtensionCodes++
			p.push(other)
		case 0x83: // EXT2
			_, e = p.uint(2)
			rep.ExtensionCodes++
			p.push(other)
		case 0x84: // EXT4
			_, e = p.uint(4)
			rep.ExtensionCodes++
			p.push(other)
		case 'X': // BINUNICODE
			e = p.str(4)
		case 0x8c: // SHORT_BINUNICODE
			e = p.str(1)
		case 0x8d: // BINUNICODE8
			e = p.str(8)
		case 'T': // BINSTRING
			e = p.str(4)
		case 'U': // SHORT_BINSTRING
			e = p.str(1)
		case 'B': // BINBYTES
			e = p.str(4)
		case 'C': // SHORT_BINBYTES
			e = p.str(1)
		case 0x8e: // BINBYTES8
			e = p.str(8)
		case 0x96: // BYTEARRAY8
			e = p.str(8)
		case 'V', 'S': // UNICODE, STRING (text, newline-terminated)
			var s string
			s, e = p.line()
			if op == 'S' {
				s = strings.Trim(s, `"'`)
			}
			p.push(pickleValue{kind: kindStr, s: s})
		case 'I', 'L', 'F': // INT, LONG, FLOAT (text)
			var s string
			s, e = p.line()
			p.push(textInt(s))
		case 'P': // PERSID (text)
			_, e = p.line()
			p.push(other)
		case 'K': // BININT1
			var n uint64
			n, e = p.uint(1)
			p.push(pickleValue{kind: kindInt, n: int64(n)})
		case 'M': // BININT2
			var n uint64
			n, e = p.uint(2)
			p.push(pickleValue{kind: kindInt, n: int64(n)})
		case 'J': // BININT
			var n uint64
			n, e = p.uint(4)
			p.push(pickleValue{kind: kindInt, n: int64(int32(n))})
		case 'G': // BINFLOAT
			_, e = p.n(8)
			p.push(other)
		case 0x8a: // LONG1
			var n uint64
			if n, e = p.uint(1); e == nil {
				var buf []byte
				buf, e = p.n(int(n))
				p.push(littleEndianInt(buf))
			}
		case 0x8b: // LONG4
			var n uint64
			if n, e = p.uint(4); e == nil {
				e = p.skip(n)
			}
			p.push(other)
		case 'p': // PUT (text index)
			var s string
			if s, e = p.line(); e == nil {
				var idx uint64
				fmt.Sscanf(s, "%d", &idx)
				p.memoPut(idx)
			}
		case 'q': // BINPUT
			var idx uint64
			if idx, e = p.uint(1); e == nil {
				p.memoPut(idx)
			}
		case 'r': // LONG_BINPUT
			var idx uint64
			if idx, e = p.uint(4); e == nil {
				p.memoPut(idx)
			}
		case 0x94: // MEMOIZE
			p.memoPut(p.nextMemo)
		case 'g': // GET (text index)
			var s string
			if s, e = p.line(); e == nil {
				var idx uint64
				fmt.Sscanf(s, "%d", &idx)
				p.push(p.memoGet(idx))
			}
		case 'h': // BINGET
			var idx uint64
			if idx, e = p.uint(1); e == nil {
				p.push(p.memoGet(idx))
			}
		case 'j': // LONG_BINGET
			var idx uint64
			if idx, e = p.uint(4); e == nil {
				p.push(p.memoGet(idx))
			}
		case 'Q': // BINPERSID
			p.pop()
			p.push(other)
		case '(': // MARK
			p.push(pickleValue{kind: kindMark})
		case ')': // EMPTY_TUPLE
			p.pushTuple(nil)
		case 0x85, 0x86, 0x87: // TUPLE1-3
			k := max(0, len(p.stack)-int(op-0x84))
			items := p.stack[k:]
			p.stack = p.stack[:k]
			p.pushTuple(items)
		case 't': // TUPLE
			p.pushTuple(p.popMark())
		case '}': // EMPTY_DICT
			p.push(pickleValue{kind: kindDict, ref: &pickleRef{}})
		case 'd': // DICT
			items := p.popMark()
			d := pickleValue{kind: kindDict, ref: &pickleRef{}}
			p.setItems(d, items)
			p.push(d)
		case 's', 'u': // SETITEM, SETITEMS
			var items []pickleValue
			if op == 'u' {
				items = p.popMark()
			} else {
				k := max(0, len(p.stack)-2)
				items, p.stack = p.stack[k:], p.stack[:k]
			}
			if len(p.stack) > 0 {
				p.setItems(p.stack[len(p.stack)-1], items)
			}
		case 'N': // NONE
			p.push(pickleValue{kind: kindNone})
		case ']', 0x88, 0x89, 0x8f, 0x97: // EMPTY_LIST, NEWTRUE, NEWFALSE, EMPTY_SET, NEXT_BUFFER
			p.push(other)
		case 'l', 0x91: // LIST, FROZENSET
			p.popMark()
			p.push(other)
		case '1', 'e', 0x90: // POP_MARK, APPENDS, ADDITEMS
			p.popMark()
		case '0', 'a': // POP, APPEND
			p.pop()
		case '2': // DUP
			v := p.pop()
			p.push(v)
			p.push(v)
		case 0x98: // READONLY_BUFFER
		default:
			rep.Err = fmt.Sprintf("unknown pickle opcode 0x%02x at byte %d", op, p.read-1)
			return
		}
		if e != nil {
			if errors.Is(e, errPickleLimit) {
				rep.Truncated = true
			} else {
				rep.Err = "malformed pickle: " + e.Error()
			}
			return
		}
	}
}

func (p *pickleReader) memoGet(idx uint64) pickleValue {
	if v, ok := p.memo[idx]; ok {
		return v
	}
	return p.parent[idx]
}

func (p *pickleReader) memoPut(idx uint64) {
	if len(p.memo) >= pickleMaxMemo {
		return
	}
	if len(p.stack) > 0 {
		p.memo[idx] = p.stack[len(p.stack)-1]
	} else {
		p.memo[idx] = pickleValue{}
	}
	if idx >= p.nextMemo {
		p.nextMemo = idx + 1
	}
}

// pickleFindings turns a report into findings. where names the pickle (a file or an archive
// entry) and format describes the container ("PyTorch checkpoint", "joblib file", ...).
func pickleFindings(rep pickleReport, where, format string) []Vulnerability {
	var dangerous, unknown []string
	for _, g := range rep.Globals {
		switch classifyPickleGlobal(g) {
		case pickleDangerous:
			dangerous = append(dangerous, g.String())
		case pickleUnknown:
			unknown = append(unknown, g.String())
		}
	}
	sort.Strings(dangerous)
	sort.Strings(unknown)
	refs := []string{
		"https://docs.python.org/3/library/pickle.html#restricting-globals",
		"https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data",
	}
	var out []Vulnerability
	if len(dangerous) > 0 {
		out = append(out, Vulnerability{
			ID: "PICKLE-RCE-001", Severity: "CRITICAL", Package: where,
			Title: "Model runs code when loaded",
			Description: fmt.Sprintf("The %s at %s imports callables that execute code or reach the operating system when it is loaded: %s. "+
				"Loading it with pickle, torch.load (without weights_only=True) or joblib runs them. Do not load this file; quarantine it and obtain the model from a trusted source, preferably as safetensors.",
				format, where, joinLimited(dangerous, 12)),
			References: refs,
		})
	}
	if rep.ExtensionCodes > 0 {
		out = append(out, Vulnerability{
			ID: "PICKLE-EXT-001", Severity: "HIGH", Package: where,
			Title:       "Pickle imports through the copyreg extension registry",
			Description: fmt.Sprintf("The %s at %s uses %d EXT opcode(s): the callables they import depend on the loading process and cannot be verified from the file.", format, where, rep.ExtensionCodes),
			References:  refs,
		})
	}
	if len(unknown) > 0 {
		out = append(out, Vulnerability{
			ID: "PICKLE-IMPORT-001", Severity: "MEDIUM", Package: where,
			Title: "Model imports code that is not on the safe list",
			Description: fmt.Sprintf("The %s at %s imports callables that are not standard tensor, array or container types: %s. "+
				"They run when the file is loaded; review them before loading the model.", format, where, joinLimited(unknown, 12)),
			References: refs,
		})
	}
	if rep.Err != "" {
		out = append(out, Vulnerability{
			ID: "PICKLE-MALFORMED-001", Severity: "MEDIUM", Package: where,
			Title:       "Malformed pickle",
			Description: fmt.Sprintf("The %s at %s could not be fully analysed (%s). Malformed opcode streams are used to hide payloads from scanners.", format, where, rep.Err),
		})
	}
	if rep.Truncated {
		out = append(out, Vulnerability{
			ID: "PICKLE-LIMIT-001", Severity: "MEDIUM", Package: where,
			Title:       "Pickle exceeds the analysis limits",
			Description: fmt.Sprintf("The %s at %s is larger than the scanner analyses (%d MiB of opcodes); imports after that point were not checked.", format, where, pickleMaxBytes>>20),
		})
	}
	if len(out) == 0 {
		out = append(out, Vulnerability{
			ID: "PICKLE-WARN-001", Severity: "LOW", Package: where,
			Title: "Pickle-based model format",
			Description: fmt.Sprintf("The %s at %s is a pickle. Its imports are all standard tensor and container types, but pickle can run code, "+
				"so load it with torch.load(weights_only=True) or convert it to safetensors.", format, where),
			References: []string{"https://huggingface.co/docs/safetensors"},
		})
	}
	return out
}

func joinLimited(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}
