// Package conan reads what the Conan C/C++ package manager writes: package references,
// conaninfo.txt and the names under which libraries are listed in vulnerability databases.
package conan

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// Files of a revision. Conan uploads the manifest after all others.
const (
	ManifestFile = "conanmanifest.txt"
	RecipeFile   = "conanfile.py"
	InfoFile     = "conaninfo.txt"
	LockFile     = "conan.lock" // written by SecureStor, for the scan
)

var (
	nameRe     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_+.-]{1,100}$`)
	versionRe  = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_+.-]{0,100}$`)
	revisionRe = regexp.MustCompile(`^[a-zA-Z0-9]{1,64}$`)
)

// Ref is a recipe reference: name/version[@user/channel].
type Ref struct {
	Name, Version, User, Channel string
}

// NewRef checks the parts of a reference as they are in a URL, where "_" is no user or channel.
func NewRef(name, version, user, channel string) (Ref, bool) {
	if user == "_" {
		user = ""
	}
	if channel == "_" {
		channel = ""
	}
	ok := nameRe.MatchString(name) && versionRe.MatchString(version) &&
		(user == "" || nameRe.MatchString(user)) && (channel == "" || user != "" && nameRe.MatchString(channel))
	return Ref{name, version, user, channel}, ok
}

// ParseRef reads name/version[@user[/channel]], and leaves out what can follow: #revision:package.
func ParseRef(s string) (Ref, bool) {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "#")
	s, _, _ = strings.Cut(s, ":")
	base, owner, _ := strings.Cut(s, "@")
	name, version, _ := strings.Cut(base, "/")
	user, channel, _ := strings.Cut(owner, "/")
	return NewRef(name, version, user, channel)
}

// FullVersion is the reference without the name.
func (r Ref) FullVersion() string {
	switch {
	case r.User == "":
		return r.Version
	case r.Channel == "":
		return r.Version + "@" + r.User
	}
	return r.Version + "@" + r.User + "/" + r.Channel
}

func (r Ref) String() string { return r.Name + "/" + r.FullVersion() }

// PURL is the package URL of the recipe.
func (r Ref) PURL() string {
	p := "pkg:conan/" + r.Name + "@" + strings.ReplaceAll(r.Version, "+", "%2B")
	q := url.Values{}
	if r.User != "" {
		q.Set("user", r.User)
	}
	if r.Channel != "" {
		q.Set("channel", r.Channel)
	}
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return p
}

// ValidRevision checks a recipe or package revision, or a package ID.
func ValidRevision(s string) bool { return revisionRe.MatchString(s) }

// Requires lists the dependencies that conaninfo.txt names with one exact version. Conan writes
// those of libraries that are part of the binary, such as static libraries in a program. Others
// are there as a range, such as zlib/1.3.Z, because any of these versions gives the same binary.
func Requires(info string) []Ref {
	var refs []Ref
	section := ""
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if section != "[requires]" || line == "" {
			continue
		}
		if r, ok := ParseRef(line); ok && exact(r.Version) {
			refs = append(refs, r)
		}
	}
	return refs
}

func exact(version string) bool {
	for _, part := range strings.Split(version, ".") {
		if part == "X" || part == "Y" || part == "Z" {
			return false
		}
	}
	return true
}

// Lock is a conan.lock file with the references. Scanners know this format, while nothing in a
// package itself says what its name and version are.
func Lock(refs []Ref) []byte {
	list := make([]string, len(refs))
	for i, r := range refs {
		list[i] = r.String()
	}
	out, _ := json.MarshalIndent(map[string]any{
		"version": "0.5", "requires": list, "build_requires": []string{}, "python_requires": []string{},
	}, "", "  ")
	return append(out, '\n')
}

// ReadLock returns the references in the conan.lock of a stored revision (a tar file).
func ReadLock(path string) ([]Ref, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Name != LockFile {
			continue
		}
		var lock struct {
			Requires []string `json:"requires"`
		}
		if err := json.NewDecoder(io.LimitReader(tr, 4<<20)).Decode(&lock); err != nil {
			return nil, err
		}
		var refs []Ref
		for _, s := range lock.Requires {
			if r, ok := ParseRef(s); ok {
				refs = append(refs, r)
			}
		}
		return refs, nil
	}
}
