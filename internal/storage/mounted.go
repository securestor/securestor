package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A drive that is not mounted looks like an empty folder on the server's own
// disk. Files written there would be on the wrong disk, and files that are
// looked for there would seem to be deleted. So a store on such a drive
// (StorageConfig.Existing) is in a folder that is only on the drive:
//
//   - nothing creates that folder, so without the drive no file can be written;
//   - every result counts only if the folder was there before and after.

// ErrNotMounted means that the folder of a store on a drive is not there.
var ErrNotMounted = errors.New("the folder is not there, so the drive is probably not mounted")

// Here returns an error if the drive of the store is not mounted.
func (o Own) Here() error { return o.bs.mounted(func() error { return nil }) }

func notMounted(err error) error {
	// err is text only: a missing drive must not pass for a missing file
	return fmt.Errorf("%w: %w: %v", ErrUnavailable, ErrNotMounted, err)
}

// mounted runs fn and makes sure that the drive was there all the time.
func (bs *BlobStorage) mounted(fn func() error) error {
	if !bs.existing {
		return fn()
	}
	dir, err := os.Open(bs.basePath) // an open folder also keeps the drive from being unmounted
	if err != nil {
		return notMounted(err)
	}
	defer dir.Close()
	before, err := dir.Stat()
	if err != nil {
		return notMounted(err)
	}
	failed := fn()
	after, err := os.Stat(bs.basePath)
	if err == nil && !os.SameFile(before, after) {
		err = errors.New("another drive is mounted there now")
	}
	if err != nil {
		return notMounted(err)
	}
	return failed
}

// mkdirAll creates a folder of the store, but never the folder of a store that
// has to exist.
func (bs *BlobStorage) mkdirAll(dir string) error {
	if !bs.existing {
		return os.MkdirAll(dir, 0o755)
	}
	rel, err := filepath.Rel(bs.basePath, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("%s is not in the folder of the store", dir)
	}
	at := bs.basePath
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		at = filepath.Join(at, part)
		if err := os.Mkdir(at, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}
