// Package tfmodule checks packaged Terraform and OpenTofu modules.
package tfmodule

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"
)

// MaxArchive is the largest packaged module: configuration and what it brings, not data.
const MaxArchive = 256 << 20

const (
	maxFiles    = 10_000
	maxUnpacked = 1 << 30
)

var (
	// What Terraform accepts in a module address. The repository name is its first part.
	nameRe   = regexp.MustCompile(`^[0-9A-Za-z](?:[0-9A-Za-z_-]{0,62}[0-9A-Za-z])?$`)
	systemRe = regexp.MustCompile(`^[0-9a-z]{1,64}$`)
)

// ValidNamespace reports whether a repository name can be used in a module address.
func ValidNamespace(s string) bool { return nameRe.MatchString(s) }

// ValidName reports whether s is "<name>/<system>", such as "vpc/aws".
func ValidName(s string) bool {
	name, system, _ := strings.Cut(s, "/")
	return nameRe.MatchString(name) && systemRe.MatchString(system)
}

// ValidVersion reports whether v is a full semantic version without "v". Build metadata is
// refused: Terraform takes 1.0.0+a and 1.0.0+b for the same version.
func ValidVersion(v string) bool {
	return semver.IsValid("v"+v) && semver.Canonical("v"+v) == "v"+v
}

// CheckID explains what is wrong with the name or version of a module.
func CheckID(name, version string) error {
	if !ValidName(name) {
		return errors.New("a module is named <name>/<system>, for example vpc/aws. The name has letters, digits, - and _, and the system only lower-case letters and digits")
	}
	if !ValidVersion(version) {
		return fmt.Errorf("%q is not a version such as 1.2.0 or 1.2.0-beta.1", version)
	}
	return nil
}

// IsConfig reports whether Terraform or OpenTofu reads the file as configuration.
func IsConfig(name string) bool {
	for _, ext := range []string{".tf", ".tofu", ".tf.json", ".tofu.json"} {
		if strings.HasSuffix(name, ext) && !strings.HasPrefix(path.Base(name), ".") {
			return true
		}
	}
	return false
}

// Walk calls fn for each file of a packaged module, with its cleaned path. It fails on
// anything that is not a module that can be used safely.
func Walk(r io.Reader, fn func(name string, size int64, src io.Reader) error) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return errors.New("it is not a .tar.gz file")
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxUnpacked + 1}
	tr := tar.NewReader(limited)
	for files := 0; ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if limited.N <= 0 {
			return fmt.Errorf("it unpacks to more than %d MB", maxUnpacked>>20)
		}
		if err != nil {
			return fmt.Errorf("it is not a complete .tar.gz file: %w", err)
		}
		name := path.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeXGlobalHeader, tar.TypeDir: // git archive writes the first
			continue
		case tar.TypeReg:
		default:
			return fmt.Errorf("%.200q is a link or special file; package the file itself", h.Name)
		}
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\\x00") {
			return fmt.Errorf("invalid file name %.200q", h.Name)
		}
		if files++; files > maxFiles {
			return fmt.Errorf("it has more than %d files", maxFiles)
		}
		if err := fn(name, h.Size, tr); err != nil {
			return err
		}
	}
}

// Check reports why a packaged module cannot be published.
func Check(r io.Reader) error {
	found, folder := false, ""
	err := Walk(r, func(name string, _ int64, _ io.Reader) error {
		base := path.Base(name)
		if strings.HasPrefix(name, ".terraform/") || strings.Contains(name, "/.terraform/") {
			return errors.New("it contains the folder .terraform, which Terraform creates itself; leave it out")
		}
		if strings.HasSuffix(base, ".tfstate") || strings.Contains(base, ".tfstate.") {
			return fmt.Errorf("it contains the state file %.200q. State can have passwords and keys in it; leave it out", name)
		}
		if IsConfig(name) {
			switch dir := path.Dir(name); {
			case dir == ".":
				found = true
			case folder == "":
				folder = dir
			}
		}
		return nil
	})
	switch {
	case err != nil:
		return err
	case found:
		return nil
	case folder != "":
		return fmt.Errorf("it has no .tf file at the top, only in folders such as %.200q. Package the content of the module's folder, not the folder", folder)
	}
	return errors.New("it has no .tf file")
}
