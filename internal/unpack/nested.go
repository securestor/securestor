package unpack

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Limits for the archives inside a package.
const (
	maxDepth       = 4       // archives within archives
	maxArchives    = 1000    // of them in one package
	maxFiles       = 200_000 // written in total
	maxNestedBytes = 4 << 30 // written for all archives inside the package
	maxRatio       = 100     // of an archive's unpacked to its packed size
	freeBytes      = 10 << 20
)

// suffixes are the archives Syft does not open by itself when they are inside a
// package. It does open Java archives.
var suffixes = []string{".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst", ".tzst", ".whl", ".egg", ".nupkg"}

func isArchive(name string) bool {
	name = strings.ToLower(name)
	for _, s := range suffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

func isDeb(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".deb") }
func isRPM(name string) bool { return strings.HasSuffix(strings.ToLower(name), ".rpm") }

// IsSystemPackage reports whether the file is a Debian or RPM package, by its name.
func IsSystemPackage(name string) bool { return isDeb(name) || isRPM(name) }

// Nested unpacks a package that contains other archives into dir, with each of
// those as a folder in its own place, so that paths stay readable
// ("tools.zip/package-lock.json"). It returns false, and leaves dir empty, for
// any other file: that needs no unpacking.
//
// The files of a Debian package are in such an inner archive, and Syft does not open an RPM
// package either. These packages are in dir themselves, too, because they say what name and
// version the files belong to.
//
// skipped is the number of inner archives left as they are because of a limit.
// Those that are damaged or encrypted stay as they are, too, but are not
// counted: source packages have such files for their own tests.
func Nested(ctx context.Context, file, name, dir string) (found bool, skipped int, err error) {
	rpm := isRPM(name)
	if !isArchive(name) && !isDeb(name) && !rpm {
		return false, 0, nil
	}
	errFound := errors.New("found")
	switch err := walk(ctx, file, func(name string, _ io.Reader) error {
		if rpm || isArchive(name) {
			return errFound
		}
		return nil
	}); {
	case ctx.Err() != nil:
		return false, 0, ctx.Err()
	case !errors.Is(err, errFound):
		return false, 0, nil
	}
	n := &nested{ctx: ctx, bytes: maxNestedBytes, files: maxFiles, archives: maxArchives}
	_, files, err := unpackTo(ctx, file, dir, maxBytes, maxFiles)
	if err == nil {
		n.files -= files
		err = n.expand(dir, 1)
	}
	if err == nil && (isDeb(name) || rpm) {
		err = place(ctx, file, name, dir)
	}
	if err != nil {
		if cerr := empty(dir); cerr != nil {
			return false, 0, cerr
		}
		if ctx.Err() != nil {
			return false, 0, ctx.Err()
		}
		if errors.Is(err, ErrTooLarge) {
			return false, 1, nil
		}
		return false, 0, nil // the tool may read what this package cannot
	}
	return true, n.skipped, nil
}

// place copies the package into dir. Both sides are opened in their folder, so that a name
// cannot lead out of it.
func place(ctx context.Context, file, name, dir string) error {
	file, err := filepath.EvalSymlinks(file) // staged as a link when it is on another file system
	if err != nil {
		return err
	}
	from, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return err
	}
	defer from.Close()
	in, err := from.Open(filepath.Base(file))
	if err != nil {
		return err
	}
	defer in.Close()
	to, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer to.Close()
	left := int64(maxBytes)
	return writeFile(to, filepath.Base(name), contextReader{ctx, in}, &left)
}

type nested struct {
	ctx             context.Context
	bytes           int64 // left
	files, archives int   // left
	skipped         int
}

// expand replaces the archives in dir by folders with their files.
func (n *nested) expand(dir string, depth int) error {
	var archives []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && isArchive(d.Name()) {
			archives = append(archives, p)
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, p := range archives {
		if n.archives <= 0 || depth > maxDepth {
			n.skipped++
			continue
		}
		n.archives--
		if err := n.replace(p, depth); err != nil {
			return err
		}
	}
	return nil
}

func (n *nested) replace(archive string, depth int) error {
	st, err := os.Stat(archive)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(archive), "unpack-")
	if err != nil {
		return err
	}
	written, files, err := unpackTo(n.ctx, archive, tmp, min(n.bytes, max(freeBytes, st.Size()*maxRatio)), n.files)
	n.bytes, n.files = max(n.bytes-written, 0), max(n.files-files, 0)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			n.skipped++
		}
		if rerr := os.RemoveAll(tmp); rerr != nil {
			return rerr
		}
		return n.ctx.Err()
	}
	if err := os.Remove(archive); err != nil {
		return err
	}
	if err := os.Rename(tmp, archive); err != nil {
		return err
	}
	return n.expand(archive, depth+1)
}

func empty(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
