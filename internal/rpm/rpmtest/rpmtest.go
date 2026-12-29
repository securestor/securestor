// Package rpmtest makes RPM packages for tests.
package rpmtest

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"

	"github.com/klauspost/compress/zstd"
)

// Tags are header values: string, []string, uint32, []uint32 or []uint16.
type Tags map[uint32]any

// Build makes a package with the given files, compressed with "gzip" or "zstd". extra adds
// tags to the header, or replaces them; nil removes one.
func Build(name, version, release, arch string, files map[string]string, compression string, extra Tags) []byte {
	var cpio bytes.Buffer
	var base, dirs []string
	var index, sizes, flags []uint32
	var modes []uint16
	names := slices.Sorted(maps.Keys(files))
	total := 0
	for i, n := range names {
		entry(&cpio, i+1, "."+n, files[n])
		dirs, index = append(dirs, path.Dir(n)+"/"), append(index, uint32(i))
		base, sizes = append(base, path.Base(n)), append(sizes, uint32(len(files[n])))
		modes, flags = append(modes, 0o100755), append(flags, 0)
		total += len(files[n])
	}
	entry(&cpio, 0, "TRAILER!!!", "")

	var payload bytes.Buffer
	var w io.WriteCloser = gzip.NewWriter(&payload)
	if compression == "zstd" {
		w, _ = zstd.NewWriter(&payload)
	}
	_, err := w.Write(cpio.Bytes())
	must(err)
	must(w.Close())

	tags := Tags{
		1000: name, 1001: version, 1002: release, 1004: "a test", 1005: "Longer text.\n", 1006: uint32(1_700_000_000),
		1009: uint32(total), 1014: "MIT", 1016: "Unspecified", 1021: "linux", 1022: arch, 1044: name + "-" + version + "-" + release + ".src.rpm",
		1047: []string{name}, 1112: []uint32{8}, 1113: []string{version + "-" + release},
		1124: "cpio", 1125: compression, 1126: "9",
	}
	if len(names) > 0 {
		tags[1116], tags[1117], tags[1118] = index, base, dirs
		tags[1028], tags[1030], tags[1037] = sizes, modes, flags
	}
	for t, v := range extra {
		if tags[t] = v; v == nil {
			delete(tags, t)
		}
	}
	h := structure(tags)
	sum := sha256.Sum256(h)
	sig := structure(Tags{273: hex.EncodeToString(sum[:]), 1000: uint32(len(h) + payload.Len()), 1007: uint32(cpio.Len())})
	sig = append(sig, make([]byte, -len(sig)&7)...)

	lead := make([]byte, 96)
	copy(lead, "\xed\xab\xee\xdb\x03\x00\x00\x00\x00\x01"+name)
	lead[77], lead[79] = 1, 5
	return slices.Concat(lead, sig, h, payload.Bytes())
}

func entry(b *bytes.Buffer, inode int, name, content string) {
	mode := 0o100755
	if inode == 0 {
		mode = 0
	}
	fmt.Fprintf(b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x", inode, mode, 0, 0, 1, 0, len(content), 0, 0, 0, 0, len(name)+1, 0)
	b.WriteString(name + "\x00")
	b.Write(make([]byte, -b.Len()&3))
	b.WriteString(content)
	b.Write(make([]byte, -b.Len()&3))
}

func structure(tags Tags) []byte {
	var index, data bytes.Buffer
	for _, tag := range slices.Sorted(maps.Keys(tags)) {
		var typ, count uint32
		var value []byte
		align := 1
		switch v := tags[tag].(type) {
		case string:
			typ, count, value = 6, 1, []byte(v+"\x00")
		case []string:
			typ, count = 8, uint32(len(v))
			for _, s := range v {
				value = append(value, s+"\x00"...)
			}
		case uint32:
			typ, count, value, align = 4, 1, binary.BigEndian.AppendUint32(nil, v), 4
		case []uint32:
			typ, count, align = 4, uint32(len(v)), 4
			for _, n := range v {
				value = binary.BigEndian.AppendUint32(value, n)
			}
		case []uint16:
			typ, count, align = 3, uint32(len(v)), 2
			for _, n := range v {
				value = binary.BigEndian.AppendUint16(value, n)
			}
		default:
			panic(fmt.Sprintf("tag %d has type %T", tag, v))
		}
		data.Write(make([]byte, -data.Len()&(align-1)))
		for _, n := range []uint32{tag, typ, uint32(data.Len()), count} {
			index.Write(binary.BigEndian.AppendUint32(nil, n))
		}
		data.Write(value)
	}
	out := []byte("\x8e\xad\xe8\x01\x00\x00\x00\x00")
	out = binary.BigEndian.AppendUint32(out, uint32(index.Len()/16))
	out = binary.BigEndian.AppendUint32(out, uint32(data.Len()))
	return slices.Concat(out, index.Bytes(), data.Bytes())
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
