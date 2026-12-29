package unpack

import (
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	arMagic      = "!<arch>\n"
	maxArMembers = 1000
)

var errAr = errors.New("damaged ar archive")

// ArMember is a file in an ar archive, the format of Debian packages.
type ArMember struct {
	Name         string
	Offset, Size int64
}

// Open reads the member from the archive.
func (m ArMember) Open(archive io.ReaderAt) *io.SectionReader {
	return io.NewSectionReader(archive, m.Offset, m.Size)
}

// ArMembers lists an ar archive of the given size.
func ArMembers(r io.ReaderAt, size int64) ([]ArMember, error) {
	magic := make([]byte, len(arMagic))
	if _, err := r.ReadAt(magic, 0); err != nil && err != io.EOF {
		return nil, err
	}
	if string(magic) != arMagic {
		return nil, errAr
	}
	var out []ArMember
	h := make([]byte, 60)
	for off := int64(len(arMagic)); off < size; {
		if n, err := r.ReadAt(h, off); n < len(h) {
			if err != io.EOF {
				return nil, err
			}
			return nil, errAr
		}
		n, err := strconv.ParseInt(strings.TrimRight(string(h[48:58]), " "), 10, 64)
		off += int64(len(h))
		if err != nil || string(h[58:]) != "`\n" || n < 0 || n > size-off || len(out) >= maxArMembers {
			return nil, errAr
		}
		out = append(out, ArMember{Name: strings.TrimSuffix(strings.TrimRight(string(h[:16]), " "), "/"), Offset: off, Size: n})
		off += n + n%2 // padded to an even length
	}
	return out, nil
}
