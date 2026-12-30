package scanner

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
	xz "github.com/therootcompany/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Single-file compression formats. joblib writes models with any of them and picks the
// decompressor from the content, whatever the file is called; datasets are shipped as .csv.gz,
// .csv.bz2 and so on.
const (
	formatZlib  = "zlib"
	formatBzip2 = "bzip2"
	formatXZ    = "xz"
	formatLZMA  = "lzma"
	formatLZ4   = "lz4"
	formatZstd  = "zstd"
)

// decompressMaxDict caps the dictionary a compressed file may ask for: it is allocated up
// front, from a size the file declares. xz -9 needs 64 MiB.
const decompressMaxDict = 128 << 20

func isCompressed(format string) bool {
	switch format {
	case formatGzip, formatZlib, formatBzip2, formatXZ, formatLZMA, formatLZ4, formatZstd:
		return true
	}
	return false
}

// compressedFormat recognises the formats above (except gzip) from a file's leading bytes.
func compressedFormat(head []byte) string {
	switch {
	case len(head) >= 10 && bytes.HasPrefix(head, []byte("BZh")) && head[3] >= '1' && head[3] <= '9' &&
		(bytes.Equal(head[4:10], []byte("\x31\x41\x59\x26\x53\x59")) || bytes.Equal(head[4:10], []byte("\x17\x72\x45\x38\x50\x90"))):
		return formatBzip2
	case bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")):
		return formatXZ
	case bytes.HasPrefix(head, []byte("\x28\xb5\x2f\xfd")):
		return formatZstd
	case bytes.HasPrefix(head, []byte("\x04\x22\x4d\x18")):
		return formatLZ4
	case len(head) >= 13 && head[0] == 0x5d && head[1] == 0 && lzmaSizePlausible(head):
		return formatLZMA
	case len(head) >= 6 && head[0]&0x0f == 8 && head[0]>>4 <= 7 && binary.BigEndian.Uint16(head)%31 == 0 && inflates(head):
		return formatZlib
	}
	return formatUnknown
}

// lzmaSizePlausible checks the uncompressed size of an LZMA-alone header: unknown (all ones)
// or below 1 TiB.
func lzmaSizePlausible(head []byte) bool {
	n := binary.LittleEndian.Uint64(head[5:13])
	return n == ^uint64(0) || n < 1<<40
}

// inflates confirms the weak two-byte zlib signature ("x^" is also plain text) by
// decompressing the start of the data.
func inflates(head []byte) bool {
	zr, err := zlib.NewReader(bytes.NewReader(head))
	if err != nil {
		return false
	}
	defer zr.Close()
	n, err := io.ReadFull(zr, make([]byte, 64))
	return n > 0 && (err == nil || err == io.ErrUnexpectedEOF)
}

// decompressor opens a compressed stream of the given format.
func decompressor(format string, r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	switch format {
	case formatGzip:
		return gzip.NewReader(br)
	case formatZlib:
		return zlib.NewReader(br)
	case formatBzip2:
		return bzip2.NewReader(br), nil
	case formatXZ:
		return xz.NewReader(br, decompressMaxDict)
	case formatLZ4:
		return lz4.NewReader(br), nil
	case formatZstd:
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(decompressMaxDict))
		if err != nil {
			return nil, err
		}
		return zr, nil
	case formatLZMA:
		head, err := br.Peek(5)
		if err != nil {
			return nil, err
		}
		if d := binary.LittleEndian.Uint32(head[1:5]); d > decompressMaxDict {
			return nil, fmt.Errorf("it needs a %d MiB dictionary, more than the %d MiB allowed", d>>20, decompressMaxDict>>20)
		}
		return lzma.NewReader(br)
	}
	return nil, fmt.Errorf("%s is not a compression format", format)
}
