package migrate

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"io"
	"net/textproto"
	"path"
	"strings"
)

const maxPythonMetadata = 4 << 20

// ReadPythonMetadata returns the core metadata fields (Requires-Python,
// Summary, ...) inside a wheel or source distribution. It is empty when the
// file has none: old packages do not need it to be installed.
func ReadPythonMetadata(file string, data []byte) textproto.MIMEHeader {
	raw := pythonMetadataFile(strings.ToLower(file), data)
	// The fields end at the first empty line; the description follows
	h, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw))).ReadMIMEHeader()
	if err != nil && err != io.EOF {
		return textproto.MIMEHeader{}
	}
	return h
}

// isPythonMetadata matches <name>.dist-info/METADATA and <name>/PKG-INFO.
func isPythonMetadata(name string) bool {
	dir, base := path.Split(strings.TrimPrefix(path.Clean("/"+name), "/"))
	if strings.Count(dir, "/") != 1 {
		return false
	}
	return base == "PKG-INFO" || base == "METADATA" && strings.HasSuffix(dir, ".dist-info/")
}

func pythonMetadataFile(file string, data []byte) []byte {
	read := func(r io.Reader) []byte {
		b, err := io.ReadAll(io.LimitReader(r, maxPythonMetadata))
		if err != nil {
			return nil
		}
		return b
	}
	if strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".zip") {
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil
		}
		for _, f := range z.File {
			if isPythonMetadata(f.Name) {
				r, err := f.Open()
				if err != nil {
					return nil
				}
				defer r.Close()
				return read(r)
			}
		}
		return nil
	}
	var r io.Reader = bytes.NewReader(data)
	if strings.HasSuffix(file, ".bz2") {
		r = bzip2.NewReader(r)
	} else {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return nil
		}
		r = gz
	}
	for t := tar.NewReader(r); ; {
		h, err := t.Next()
		if err != nil {
			return nil
		}
		if h.Typeflag == tar.TypeReg && isPythonMetadata(h.Name) {
			return read(t)
		}
	}
}
