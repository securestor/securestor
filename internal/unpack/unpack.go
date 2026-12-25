// Package unpack writes archives to a folder for tools that read them there.
// Links and devices are left out: a tool that follows one would read the
// server's own files, or never stop reading. Entries that point outside the
// folder are left out, too.
package unpack

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/therootcompany/xz"
)

// ErrTooLarge is wrapped by the error for an archive that exceeds a limit.
var ErrTooLarge = errors.New("it unpacks to more than the server scans")

var errFormat = errors.New("not a zip or tar archive")

// maxBytes bounds what one call writes. Uploads pass ArchiveCheck's stricter
// limits first.
const maxBytes = 8 << 30

const maxXZDict = 128 << 20 // allocated up front; xz -9 needs 64 MiB

// File writes the regular files of a zip, tar, tar.gz, tar.bz2 or tar.xz into
// dir. The content decides the format, not the name.
func File(ctx context.Context, file, dir string) error {
	_, _, err := unpackTo(ctx, file, dir, maxBytes, maxFiles)
	return err
}

// unpackTo returns how many bytes and files it wrote, also on failure.
func unpackTo(ctx context.Context, file, dir string, maxBytes int64, maxFiles int) (int64, int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()
	left, files := maxBytes, 0
	err = walk(ctx, file, func(name string, src io.Reader) error {
		if files++; files > maxFiles {
			return fmt.Errorf("%w: more than %d files", ErrTooLarge, maxFiles)
		}
		return writeFile(root, name, src, &left)
	})
	return maxBytes - left, files, err
}

// walk calls fn for each regular file of an archive.
func walk(ctx context.Context, file string, fn func(name string, src io.Reader) error) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(contextReader{ctx, f}, 64<<10)
	head, err := br.Peek(512)
	if err != nil && err != io.EOF {
		return err
	}
	var r io.Reader = br
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return walkZip(ctx, f, fn)
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		r, err = gzip.NewReader(br)
	case bytes.HasPrefix(head, []byte("BZh")):
		r = bzip2.NewReader(br)
	case bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")):
		r, err = xz.NewReader(br, maxXZDict)
	case len(head) >= 262 && string(head[257:262]) == "ustar":
	default:
		return errFormat
	}
	if err != nil && err != io.EOF {
		return err
	}
	tr := tar.NewReader(r)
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
		if err := fn(h.Name, tr); err != nil {
			return err
		}
	}
}

func walkZip(ctx context.Context, f *os.File, fn func(name string, src io.Reader) error) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return err
	}
	for _, e := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !e.Mode().IsRegular() {
			continue
		}
		if e.Flags&1 != 0 {
			return errors.New("the archive is encrypted")
		}
		src, err := e.Open()
		if err != nil {
			return err
		}
		err = fn(e.Name, contextReader{ctx, src})
		src.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func writeFile(root *os.Root, name string, src io.Reader, left *int64) error {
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
	if *left -= n; *left < 0 {
		err = ErrTooLarge
	}
	return err
}

// contextReader ends a read when the scan's time is over.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
