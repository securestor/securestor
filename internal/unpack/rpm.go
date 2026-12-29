package unpack

import (
	"encoding/binary"
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
)

const (
	rpmMagic    = "\xed\xab\xee\xdb"
	rpmLeadSize = 96
	// rpm itself has these limits
	maxRPMHeader = 256 << 20
	maxRPMTags   = 0xffff
)

var (
	errRPM  = errors.New("damaged RPM package")
	errCpio = errors.New("damaged cpio archive")
)

// RPMLayout says where the parts of an RPM package are.
type RPMLayout struct {
	// Signature and Header are the header structures, from their magic number on.
	Signature, Header int64
	SignatureEnd      int64 // without padding
	Payload           int64 // the compressed cpio archive, up to the end of the file
}

// ReadRPMLayout finds the parts of a package of the given size.
func ReadRPMLayout(r io.ReaderAt, size int64) (RPMLayout, error) {
	lead := make([]byte, 5)
	if n, err := r.ReadAt(lead, 0); n < len(lead) {
		if err != io.EOF {
			return RPMLayout{}, err
		}
		return RPMLayout{}, errRPM
	}
	if string(lead[:4]) != rpmMagic || lead[4] < 3 {
		return RPMLayout{}, errRPM
	}
	l := RPMLayout{Signature: rpmLeadSize}
	end, err := rpmHeaderEnd(r, l.Signature, size)
	if err != nil {
		return RPMLayout{}, err
	}
	l.SignatureEnd = end
	l.Header = (end + 7) &^ 7
	if l.Payload, err = rpmHeaderEnd(r, l.Header, size); err != nil {
		return RPMLayout{}, err
	}
	return l, nil
}

func rpmHeaderEnd(r io.ReaderAt, at, size int64) (int64, error) {
	h := make([]byte, 16)
	if n, err := r.ReadAt(h, at); n < len(h) {
		if err != io.EOF {
			return 0, err
		}
		return 0, errRPM
	}
	tags, data := int64(binary.BigEndian.Uint32(h[8:])), int64(binary.BigEndian.Uint32(h[12:]))
	if string(h[:4]) != "\x8e\xad\xe8\x01" || tags > maxRPMTags || data > maxRPMHeader {
		return 0, errRPM
	}
	end := at + 16 + 16*tags + data
	if end > size {
		return 0, errRPM
	}
	return end, nil
}

// walkCpio calls fn for each regular file of a cpio archive in the "newc" format, which RPM
// packages use. Of files that are hard links to each other, only the last has the content.
func walkCpio(r io.Reader, fn func(name string, src io.Reader) error) error {
	h := make([]byte, 110)
	for {
		if _, err := io.ReadFull(r, h); err != nil {
			return errCpio
		}
		if magic := string(h[:6]); magic != "070701" && magic != "070702" {
			return errCpio // also packages with files over 4 GiB, which have no names here
		}
		var field [13]int64
		for i := range field {
			n, err := strconv.ParseUint(string(h[6+8*i:14+8*i]), 16, 32)
			if err != nil {
				return errCpio
			}
			field[i] = int64(n)
		}
		mode, links, size, nameSize := field[1], field[4], field[6], field[11]
		if nameSize < 1 || nameSize > 64<<10 {
			return errCpio
		}
		name := make([]byte, nameSize+pad4(110+nameSize))
		if _, err := io.ReadFull(r, name); err != nil {
			return errCpio
		}
		file := string(name[:nameSize-1])
		if file == "TRAILER!!!" {
			return nil
		}
		content := &io.LimitedReader{R: r, N: size}
		if mode&0o170000 == 0o100000 && (size > 0 || links < 2) {
			if err := fn(path.Clean(strings.TrimLeft(file, "/")), content); err != nil {
				return err
			}
		}
		if _, err := io.CopyN(io.Discard, r, content.N+pad4(size)); err != nil {
			return errCpio
		}
	}
}

func pad4(n int64) int64 { return -n & 3 }
