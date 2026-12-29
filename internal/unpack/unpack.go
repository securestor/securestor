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

	"github.com/klauspost/compress/zstd"
	"github.com/therootcompany/xz"
)

// ErrTooLarge is wrapped by the error for an archive that exceeds a limit.
var ErrTooLarge = errors.New("it unpacks to more than the server scans")

var errFormat = errors.New("not a zip or tar archive")

// maxBytes bounds what one call writes. Uploads pass ArchiveCheck's stricter
// limits first.
const maxBytes = 8 << 30

const maxXZDict = 128 << 20 // allocated up front; xz -9 needs 64 MiB

const maxZstdWindow = 128 << 20 // zstd --long=27

// File writes the regular files of a zip or ar archive, an RPM package, or a tar that can be
// compressed with gzip, bzip2, xz or zstd, into dir. The content decides the format, not the name.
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
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return walkZip(ctx, f, fn)
	case bytes.HasPrefix(head, []byte(arMagic)):
		return walkAr(ctx, f, fn)
	case bytes.HasPrefix(head, []byte(rpmMagic)):
		return walkRPM(ctx, f, fn)
	}
	r, err := TarStream(br)
	if err != nil {
		return err
	}
	defer r.Close()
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

// TarStream decompresses a tar stream; its content decides the compression. It
// fails when the stream is not a tar file as far as the start shows.
func TarStream(src io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(src)
	head, err := br.Peek(512)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if r, err := decompress(br, head); r != nil || err != nil {
		return r, err
	}
	if len(head) >= 262 && string(head[257:262]) == "ustar" {
		return io.NopCloser(br), nil
	}
	return nil, errFormat
}

// decompress returns nil for a stream that starts with head and is not compressed.
func decompress(br io.Reader, head []byte) (io.ReadCloser, error) {
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		r, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		return r, nil
	case bytes.HasPrefix(head, []byte("BZh")):
		return io.NopCloser(bzip2.NewReader(br)), nil
	case bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")):
		r, err := xz.NewReader(br, maxXZDict)
		if err != nil {
			return nil, err
		}
		return io.NopCloser(r), nil
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		r, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdWindow))
		if err != nil {
			return nil, err
		}
		return r.IOReadCloser(), nil
	}
	return nil, nil
}

func walkAr(ctx context.Context, f *os.File, fn func(name string, src io.Reader) error) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	members, err := ArMembers(f, st.Size())
	if err != nil {
		return err
	}
	for _, m := range members {
		if err := fn(m.Name, contextReader{ctx, m.Open(f)}); err != nil {
			return err
		}
	}
	return nil
}

func walkRPM(ctx context.Context, f *os.File, fn func(name string, src io.Reader) error) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	l, err := ReadRPMLayout(f, st.Size())
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(contextReader{ctx, io.NewSectionReader(f, l.Payload, st.Size()-l.Payload)}, 64<<10)
	head, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return err
	}
	r, err := decompress(br, head)
	if err != nil {
		return err
	}
	if r == nil {
		return walkCpio(br, fn)
	}
	defer r.Close()
	return walkCpio(r, fn)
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
