package tfmodule

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

// A provider has one .zip file for each platform. Each is an artifact of its own, with the name
// "<type>/<os>_<arch>", such as "acme/linux_amd64". A module cannot have such a name: its second
// part has no underscore.

// DefaultProtocol is the plugin protocol of a provider that does not name another one.
const DefaultProtocol = "5.0"

const (
	maxProviderFiles    = 1000
	maxProviderUnpacked = 4 << 30

	providerPrefix = "terraform-provider-"
	sumsSuffix     = "_SHA256SUMS"
)

var (
	// What Terraform accepts in a provider address. It turns upper-case letters into lower-case ones.
	providerRe = regexp.MustCompile(`^[0-9a-z]+(?:-[0-9a-z]+)*$`)
	platformRe = regexp.MustCompile(`^[0-9a-z]{1,32}_[0-9a-z]{1,32}$`)
	protocolRe = regexp.MustCompile(`^[1-9][0-9]?\.[0-9]{1,2}$`)
)

// ValidProviderPart reports whether s can be the namespace or the type in a provider address.
func ValidProviderPart(s string) bool {
	return len(s) <= 64 && providerRe.MatchString(s) && !strings.HasPrefix(s, "terraform-provider")
}

// ValidPlatform reports whether s is "<os>_<arch>".
func ValidPlatform(s string) bool { return platformRe.MatchString(s) }

// ValidProtocol reports whether s is a version of the plugin protocol, such as "6.0".
func ValidProtocol(s string) bool { return protocolRe.MatchString(s) }

// SplitProvider splits the artifact name of a provider into its type and platform.
func SplitProvider(name string) (kind, platform string, ok bool) {
	kind, platform, _ = strings.Cut(name, "/")
	return kind, platform, ValidProviderPart(kind) && ValidPlatform(platform)
}

// ProviderFile is the name that the file of a provider has in every registry.
func ProviderFile(kind, version, platform string) string {
	return providerPrefix + kind + "_" + version + "_" + platform + ".zip"
}

// ProviderSums is the name of the list with the checksums of a version.
func ProviderSums(kind, version string) string {
	return providerPrefix + kind + "_" + version + sumsSuffix
}

// ParseProviderFile is the reverse of ProviderFile.
func ParseProviderFile(file string) (kind, version, platform string, err error) {
	bad := fmt.Errorf("the file of a provider is named %s<type>_<version>_<os>_<arch>.zip, for example %s", providerPrefix, ProviderFile("acme", "1.0.0", "linux_amd64"))
	rest, ok1 := strings.CutPrefix(file, providerPrefix)
	rest, ok2 := strings.CutSuffix(rest, ".zip")
	parts := strings.SplitN(rest, "_", 3)
	if !ok1 || !ok2 || len(parts) != 3 || !ValidPlatform(parts[2]) {
		return "", "", "", bad
	}
	if !ValidProviderPart(parts[0]) {
		return "", "", "", errors.New("the type of a provider has only lower-case letters, digits and single hyphens between them, up to 64 characters")
	}
	if !ValidVersion(parts[1]) {
		return "", "", "", fmt.Errorf("%q is not a version such as 1.2.0 or 1.2.0-beta.1", parts[1])
	}
	return parts[0], parts[1], parts[2], nil
}

// ParseProviderSums is the reverse of ProviderSums.
func ParseProviderSums(file string) (kind, version string, ok bool) {
	rest, ok1 := strings.CutPrefix(file, providerPrefix)
	rest, ok2 := strings.CutSuffix(rest, sumsSuffix)
	kind, version, _ = strings.Cut(rest, "_")
	return kind, version, ok1 && ok2 && ValidProviderPart(kind) && ValidVersion(version)
}

// IsZip reports whether a file starts as a .zip file does: a provider, and not a module.
func IsZip(r io.ReaderAt) bool {
	var start [4]byte
	_, err := r.ReadAt(start[:], 0)
	return err == nil && string(start[:]) == "PK\x03\x04"
}

// CheckProvider checks the .zip file of a provider. Terraform unpacks it and starts the program.
func CheckProvider(r io.ReaderAt, size int64, kind string) error {
	z, err := zip.NewReader(r, size)
	if err != nil || !IsZip(r) {
		return errors.New("it is not a .zip file")
	}
	if len(z.File) > maxProviderFiles {
		return fmt.Errorf("it has more than %d files", maxProviderFiles)
	}
	program, total := false, uint64(0)
	for _, f := range z.File {
		if !filepath.IsLocal(f.Name) || strings.ContainsAny(f.Name, "\\:\x00") {
			return fmt.Errorf("the path %.200q is not allowed", f.Name)
		}
		if mode := f.Mode(); !mode.IsRegular() && !mode.IsDir() {
			return fmt.Errorf("%.200q is not a file: links are not allowed", f.Name)
		}
		if f.UncompressedSize64 > maxProviderUnpacked {
			return errors.New("it is too large when unpacked")
		}
		if total += f.UncompressedSize64; total > maxProviderUnpacked {
			return errors.New("it is too large when unpacked")
		}
		if f.Mode().IsRegular() && !strings.Contains(f.Name, "/") && strings.HasPrefix(f.Name, providerPrefix+kind) {
			program = true
		}
	}
	if !program {
		return fmt.Errorf("the program %s%s must be at the top of the archive, not in a folder", providerPrefix, kind)
	}
	return nil
}
