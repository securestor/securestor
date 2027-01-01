package tfmodule

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

const maxLinks = 16 // that lead from one to the next

type archived struct {
	offset, size int64
	mode         int64
	link         string // where it leads, for a symbolic link
}

// FromArchive makes a packaged module out of an archive of a Git repository, in which everything
// is in one folder. Terraform does not follow links in a package, so each is replaced by what it
// leads to. A link to something outside the repository is left out, and so are the folders for the
// module's developers: the libraries of its tests would count as part of the module.
func FromArchive(src io.Reader, dst io.Writer) error {
	gz, err := gzip.NewReader(src)
	if err != nil {
		return errors.New("it is not a .tar.gz file")
	}
	defer gz.Close()
	tmp, err := os.CreateTemp("", "tf-archive-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(gz, maxUnpacked+1))
	if err != nil {
		return fmt.Errorf("it is not a complete .tar.gz file: %w", err)
	}
	if n > maxUnpacked {
		return fmt.Errorf("it unpacks to more than %d MB", maxUnpacked>>20)
	}
	files, err := readArchive(tmp)
	if err != nil {
		return err
	}

	zw := gzip.NewWriter(dst)
	w := &repackager{files: files, src: tmp, tw: tar.NewWriter(zw)}
	for name := range files {
		w.names = append(w.names, name)
	}
	slices.Sort(w.names)
	for _, name := range w.names {
		if top, _, ok := strings.Cut(name, "/"); ok && (top == "test" || top == "tests" || strings.HasPrefix(top, ".")) {
			continue
		}
		if err := w.add(name, name, 0); err != nil {
			return err
		}
	}
	return errors.Join(w.tw.Close(), zw.Close())
}

// readArchive lists the files and links without the folder they are all in.
func readArchive(f *os.File) (map[string]archived, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	files := map[string]archived{}
	for tr := tar.NewReader(f); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, fmt.Errorf("it is not a complete .tar.gz file: %w", err)
		}
		_, name, ok := strings.Cut(path.Clean(h.Name), "/")
		if !ok || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeSymlink {
			continue
		}
		if path.IsAbs(h.Name) || strings.HasPrefix(path.Clean(h.Name), "../") {
			return nil, fmt.Errorf("invalid file name %.200q", h.Name)
		}
		if len(files) >= maxFiles {
			return nil, fmt.Errorf("it has more than %d files", maxFiles)
		}
		at, err := f.Seek(0, io.SeekCurrent) // tar.Reader reads no further than the header
		if err != nil {
			return nil, err
		}
		a := archived{offset: at, size: h.Size, mode: 0o644 | h.Mode&0o111}
		if h.Typeflag == tar.TypeSymlink {
			a.link = h.Linkname
		}
		files[name] = a
	}
}

type repackager struct {
	files map[string]archived
	names []string // sorted
	src   io.ReaderAt
	tw    *tar.Writer
	count int
	total int64
}

// add writes the file or link called from under the name to.
func (w *repackager) add(to, from string, links int) error {
	f, ok := w.files[from]
	if ok && f.link == "" {
		w.count, w.total = w.count+1, w.total+f.size
		if w.count > maxFiles || w.total > maxUnpacked {
			return fmt.Errorf("with what its links lead to, it has more than %d files or %d MB", maxFiles, maxUnpacked>>20)
		}
		if err := w.tw.WriteHeader(&tar.Header{Name: to, Mode: f.mode, Size: f.size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		_, err := io.Copy(w.tw, io.NewSectionReader(w.src, f.offset, f.size))
		return err
	}
	if links++; !ok || links > maxLinks || path.IsAbs(f.link) {
		return nil
	}
	target, ok := w.follow(path.Join(path.Dir(from), f.link))
	if !ok {
		return nil
	}
	if _, ok := w.files[target]; ok {
		return w.add(to, target, links)
	}
	// A folder. One that the link itself is in has no end.
	if target == "." || strings.HasPrefix(from, target+"/") {
		return nil
	}
	i, _ := slices.BinarySearch(w.names, target+"/")
	for ; i < len(w.names) && strings.HasPrefix(w.names[i], target+"/"); i++ {
		if err := w.add(to+strings.TrimPrefix(w.names[i], target), w.names[i], links); err != nil {
			return err
		}
	}
	return nil
}

// follow replaces links to folders in a path. It reports false for a path outside the archive.
func (w *repackager) follow(p string) (string, bool) {
	for range maxLinks {
		if p == ".." || strings.HasPrefix(p, "../") {
			return "", false
		}
		changed := false
		for i, r := range p {
			if r != '/' {
				continue
			}
			if f, ok := w.files[p[:i]]; ok && f.link != "" {
				if path.IsAbs(f.link) {
					return "", false
				}
				p, changed = path.Join(path.Dir(p[:i]), f.link, p[i:]), true
				break
			}
		}
		if !changed {
			return p, true
		}
	}
	return "", false
}
