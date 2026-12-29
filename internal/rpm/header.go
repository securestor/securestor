package rpm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
)

// maxHeader is far above the largest packages of distributions (kernels need about 10 MiB).
const maxHeader = 64 << 20

var (
	errDamaged = errors.New("the package is damaged")
	errLarge   = errors.New("the package header is too large")
)

// Tags of the header (https://rpm-software-management.github.io/rpm/manual/tags.html).
const (
	tagName, tagVersion, tagRelease, tagEpoch = 1000, 1001, 1002, 1003
	tagSummary, tagDescription, tagBuildTime  = 1004, 1005, 1006
	tagBuildHost, tagSize, tagVendor          = 1007, 1009, 1011
	tagLicense, tagPackager, tagGroup, tagURL = 1014, 1015, 1016, 1020
	tagArch, tagOldFileNames, tagFileModes    = 1022, 1027, 1030
	tagFileFlags, tagSourceRPM                = 1037, 1044
	tagArchiveSize, tagNoSource, tagNoPatch   = 1046, 1051, 1052
	tagChangelogTime, tagChangelogName        = 1080, 1081
	tagChangelogText                          = 1082
	tagDirIndexes, tagBaseNames, tagDirNames  = 1116, 1117, 1118
	tagLongSize                               = 5009

	// of the signature
	sigSize, sigPayloadSize         = 1000, 1007
	sigLongSize, sigLongArchiveSize = 270, 271
)

type entry struct{ typ, offset, count uint32 }

// header is a header structure: values by tag.
type header struct {
	tags map[uint32]entry
	data []byte
}

// readHeader reads the structure from start, its magic number, to end.
func readHeader(r io.ReaderAt, start, end int64) (*header, error) {
	if end-start > maxHeader {
		return nil, errLarge
	}
	b := make([]byte, end-start)
	if _, err := io.ReadFull(io.NewSectionReader(r, start, end-start), b); err != nil {
		return nil, errDamaged
	}
	n := int(binary.BigEndian.Uint32(b[8:])) // ReadRPMLayout has checked that the tags fit
	h := &header{tags: make(map[uint32]entry, n), data: b[16+16*n:]}
	for i := range n {
		e := b[16+16*i:]
		tag := binary.BigEndian.Uint32(e)
		if _, twice := h.tags[tag]; twice {
			return nil, errDamaged
		}
		h.tags[tag] = entry{binary.BigEndian.Uint32(e[4:]), binary.BigEndian.Uint32(e[8:]), binary.BigEndian.Uint32(e[12:])}
	}
	return h, nil
}

func (h *header) has(tag uint32) bool {
	_, ok := h.tags[tag]
	return ok
}

// strings returns the texts of a tag, or nil if there are none or they do not fit.
func (h *header) strings(tag uint32) []string {
	e, ok := h.tags[tag]
	if !ok || e.typ != 6 && e.typ != 8 && e.typ != 9 || int64(e.offset) > int64(len(h.data)) {
		return nil
	}
	rest := h.data[e.offset:]
	if int64(e.count) > int64(len(rest)) { // each has at least the byte that ends it
		return nil
	}
	out := make([]string, 0, e.count)
	for range e.count {
		i := bytes.IndexByte(rest, 0)
		if i < 0 {
			return nil
		}
		out = append(out, string(rest[:i]))
		rest = rest[i+1:]
	}
	return out
}

// text returns the first text of a tag. That is the untranslated one.
func (h *header) text(tag uint32) string {
	if s := h.strings(tag); len(s) > 0 {
		return s[0]
	}
	return ""
}

// numbers returns the values of a tag, or nil if there are none or they do not fit.
func (h *header) numbers(tag uint32) []uint64 {
	e, ok := h.tags[tag]
	width := map[uint32]int64{2: 1, 3: 2, 4: 4, 5: 8}[e.typ]
	if !ok || width == 0 || int64(e.offset)+int64(e.count)*width > int64(len(h.data)) {
		return nil
	}
	out := make([]uint64, e.count)
	b := h.data[e.offset:]
	for i := range out {
		switch width {
		case 1:
			out[i] = uint64(b[i])
		case 2:
			out[i] = uint64(binary.BigEndian.Uint16(b[2*i:]))
		case 4:
			out[i] = uint64(binary.BigEndian.Uint32(b[4*i:]))
		case 8:
			out[i] = binary.BigEndian.Uint64(b[8*i:])
		}
	}
	return out
}

// number returns the first value of a tag that has one, or 0.
func (h *header) number(tags ...uint32) int64 {
	for _, tag := range tags {
		if n := h.numbers(tag); len(n) > 0 && n[0] <= math.MaxInt64 {
			return int64(n[0])
		}
	}
	return 0
}
