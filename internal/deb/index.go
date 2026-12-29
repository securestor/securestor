package deb

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Entry is one package in a component of a suite.
type Entry struct {
	Component string
	Name      string
	Version   string // Package.ArtifactVersion
	Control   string
	Size      int64
	SHA256    string // hex
}

func (e Entry) arch() string { return e.Version[strings.LastIndexByte(e.Version, '_')+1:] }

// Index is the metadata of one suite. The same entries always give the same files.
type Index struct {
	Files  map[string][]byte // by path below dists/<suite>/
	byHash map[string]string
	fields string
	sums   string
}

// always are listed also without packages of their own: a client whose architecture is missing
// complains, although it can use packages for all architectures.
var always = []string{"all", "amd64", "arm64"}

// Build writes the index files of a suite.
func Build(entries []Entry) (*Index, error) {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b Entry) int {
		return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version)
	})
	archs, components := map[string]bool{}, map[string]bool{}
	for _, a := range always {
		archs[a] = true
	}
	for _, e := range entries {
		archs[e.arch()], components[e.Component] = true, true
	}
	x := &Index{Files: map[string][]byte{}, byHash: map[string]string{}}
	archList, compList := slices.Sorted(maps.Keys(archs)), slices.Sorted(maps.Keys(components))
	for _, comp := range compList {
		for _, arch := range archList {
			var b bytes.Buffer
			for _, e := range entries {
				// Packages for all architectures are in every list, for tools that read only one
				if e.Component != comp || e.arch() != arch && e.arch() != "all" {
					continue
				}
				fmt.Fprintf(&b, "%s\nFilename: %s\nSize: %d\nSHA256: %s\n\n", e.Control, PoolPath(e.Name, e.Version), e.Size, e.SHA256)
			}
			var z bytes.Buffer
			gz := gzip.NewWriter(&z)
			if _, err := gz.Write(b.Bytes()); err != nil {
				return nil, err
			}
			if err := gz.Close(); err != nil {
				return nil, err
			}
			base := comp + "/binary-" + arch + "/Packages"
			x.Files[base], x.Files[base+".gz"] = b.Bytes(), z.Bytes()
		}
	}
	var sums strings.Builder
	for _, p := range slices.Sorted(maps.Keys(x.Files)) {
		h := sha256.Sum256(x.Files[p])
		sum := hex.EncodeToString(h[:])
		fmt.Fprintf(&sums, " %s %d %s\n", sum, len(x.Files[p]), p)
		x.byHash[p[:strings.LastIndexByte(p, '/')]+"/by-hash/SHA256/"+sum] = p
	}
	x.fields = "Architectures: " + strings.Join(archList, " ") + "\nComponents: " + strings.Join(compList, " ") + "\n"
	x.sums = sums.String()
	return x, nil
}

// Get returns an index file by its name or its hash (…/by-hash/SHA256/<hash>).
func (x *Index) Get(p string) ([]byte, bool) {
	if named, ok := x.byHash[p]; ok {
		p = named
	}
	data, ok := x.Files[p]
	return data, ok
}

// Size is about how much memory the index uses.
func (x *Index) Size() int {
	n := len(x.sums)
	for _, f := range x.Files {
		n += len(f)
	}
	return n
}

// Release is the file that names the others with their hashes, to be signed.
func (x *Index) Release(label, suite string, now time.Time) []byte {
	return []byte("Origin: SecureStor\nLabel: " + label + "\nSuite: " + suite + "\nCodename: " + suite +
		"\nDate: " + now.UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC") + "\n" + x.fields +
		"Acquire-By-Hash: yes\nSHA256:\n" + x.sums)
}
