package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// maxUnpackedBytes bounds what unpackTarGz and unpackZip write. Uploads pass
// ArchiveCheck's stricter limits first.
const maxUnpackedBytes = 8 << 30

// unpackTarGz writes the regular files of a .tar.gz into dir. Links and
// devices are left out: a scanner that follows one would read the server's
// own files, or never stop reading.
func unpackTarGz(file, dir string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tr, left := tar.NewReader(gz), int64(maxUnpackedBytes)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if err := unpackFile(root, h.Name, tr, &left); err != nil {
			return err
		}
	}
}

// unpackZip does the same for a zip file.
func unpackZip(file, dir string) error {
	zr, err := zip.OpenReader(file)
	if err != nil {
		return err
	}
	defer zr.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	left := int64(maxUnpackedBytes)
	for _, e := range zr.File {
		if !e.Mode().IsRegular() {
			continue
		}
		src, err := e.Open()
		if err != nil {
			return err
		}
		err = unpackFile(root, e.Name, src, &left)
		src.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func unpackFile(root *os.Root, name string, src io.Reader, left *int64) error {
	name = path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if !filepath.IsLocal(name) {
		return nil // outside the folder: no package tool would install it
	}
	if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return fmt.Errorf("unpack %q: %w", name, err)
	}
	// Truncating: of two entries with one name the last counts, as for tar and npm
	dst, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("unpack %q: %w", name, err)
	}
	n, err := io.Copy(dst, io.LimitReader(src, *left+1))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if *left -= n; err == nil && *left < 0 {
		err = errors.New("the package unpacks to more than the server scans")
	}
	return err
}
