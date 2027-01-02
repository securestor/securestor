package handlers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// A public library names the versions of other libraries that it needs at least (go.mod), or that its
// authors last built it with (Cargo.lock). Who uses it gets others, each of which comes through the
// proxy and is scanned itself. So these files are left out of the scan, and the library is judged by
// its own name and version, which its files alone do not say.

const maxScanUnpacked = 4 << 30

// selfFolder has the file that names the library itself.
const selfFolder = "securestor-scan/"

// scanCopy writes the file to scan. The caller removes it.
func scanCopy(pattern, file string, write func(out *os.File, in *os.File) error) (string, error) {
	in, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	err = write(out, in)
	if err = errors.Join(err, out.Close()); err != nil {
		os.Remove(out.Name())
		return "", fmt.Errorf("prepare the scan: %w", err)
	}
	return out.Name(), nil
}

func goScanInput(artifactPath, file string) (string, error) {
	f, ok := parseGoFile(artifactPath)
	if !ok {
		return "", fmt.Errorf("not a Go module: %s", artifactPath)
	}
	return scanCopy("go-scan-*.zip", file, func(out, in *os.File) error {
		info, err := in.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(in, info.Size())
		if err != nil {
			return err
		}
		zw := zip.NewWriter(out)
		for _, e := range zr.File {
			if base := path.Base(e.Name); base == "go.mod" || base == "go.sum" || strings.HasPrefix(e.Name, selfFolder) {
				continue
			}
			if err := zw.Copy(e); err != nil { // packed as it is
				return err
			}
		}
		w, err := zw.Create(selfFolder + "go.mod")
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "module securestor.scan\n\ngo 1.21\n\nrequire %s %s\n", f.path, f.version); err != nil {
			return err
		}
		return zw.Close()
	})
}

func cargoScanInput(artifactPath, file string) (string, error) {
	name, version, ok := cargoCrate(artifactPath)
	if !ok {
		return "", fmt.Errorf("not a crate: %s", artifactPath)
	}
	return scanCopy("cargo-scan-*.crate", file, func(out, in *os.File) error {
		gz, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		limited := &io.LimitedReader{R: gz, N: maxScanUnpacked}
		tr := tar.NewReader(limited)
		gw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
		tw := tar.NewWriter(gw)
		for {
			e, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if path.Base(e.Name) == "Cargo.lock" || strings.HasPrefix(e.Name, selfFolder) {
				continue
			}
			if err := tw.WriteHeader(e); err != nil {
				return err
			}
			if _, err := io.Copy(tw, tr); err != nil {
				return err
			}
		}
		if limited.N <= 0 {
			return errors.New("the crate unpacks to too much data")
		}
		lock := fmt.Sprintf("version = 3\n\n[[package]]\nname = %q\nversion = %q\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", name, version)
		if err := tw.WriteHeader(&tar.Header{Name: selfFolder + "Cargo.lock", Mode: 0o644, Size: int64(len(lock)), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := io.WriteString(tw, lock); err != nil {
			return err
		}
		return errors.Join(tw.Close(), gw.Close())
	})
}

// cargoCrate reads "crates/<name>/<name>-<version>.crate".
func cargoCrate(p string) (name, version string, ok bool) {
	segs := strings.Split(p, "/")
	if len(segs) != 3 || segs[0] != "crates" {
		return "", "", false
	}
	version, ok = strings.CutPrefix(segs[2], segs[1]+"-")
	version, crate := strings.CutSuffix(version, ".crate")
	return segs[1], version, ok && crate && cargoVersionRe.MatchString(version)
}
