package rpm

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
)

// Index is the metadata of one channel. The same packages in the same order always give the
// same files: a client reads repomd.xml and its signature in two requests.
type Index struct {
	files map[string][]byte // by path below the channel
}

// Build writes the index files of a channel. revision is shown to clients, for example the time
// of the last change.
func Build(packages []Fragments, revision int64) (*Index, error) {
	x := &Index{files: map[string][]byte{}}
	rev := strconv.FormatInt(revision, 10)
	var repomd xmlWriter
	repomd.WriteString(xmlStart + `<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">` + "\n")
	repomd.element("  ", "revision", rev)
	for _, list := range []struct {
		name, element, xmlns string
		of                   func(Fragments) []byte
	}{
		{"primary", "metadata", `xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm"`, func(f Fragments) []byte { return f.Primary }},
		{"filelists", "filelists", `xmlns="http://linux.duke.edu/metadata/filelists"`, func(f Fragments) []byte { return f.Files }},
		{"other", "otherdata", `xmlns="http://linux.duke.edu/metadata/other"`, func(f Fragments) []byte { return f.Other }},
	} {
		var z bytes.Buffer
		gz, open := gzip.NewWriter(&z), sha256.New()
		plain := &counter{w: io.MultiWriter(gz, open)}
		fmt.Fprintf(plain, "%s<%s %s packages=\"%d\">\n", xmlStart, list.element, list.xmlns, len(packages))
		for _, p := range packages {
			_, _ = plain.Write(list.of(p))
		}
		fmt.Fprintf(plain, "</%s>\n", list.element)
		if err := gz.Close(); err != nil {
			return nil, err
		}
		h := sha256.Sum256(z.Bytes())
		sum := hex.EncodeToString(h[:])
		path := "repodata/" + sum + "-" + list.name + ".xml.gz"
		x.files[path] = z.Bytes()

		repomd.WriteString("  <data" + attrs("type", list.name) + ">\n")
		repomd.element("    ", "checksum", sum, "type", "sha256")
		repomd.element("    ", "open-checksum", hex.EncodeToString(open.Sum(nil)), "type", "sha256")
		repomd.element("    ", "location", "", "href", path)
		repomd.element("    ", "timestamp", rev)
		repomd.element("    ", "size", strconv.Itoa(z.Len()))
		repomd.element("    ", "open-size", strconv.FormatInt(plain.n, 10))
		repomd.WriteString("  </data>\n")
	}
	repomd.WriteString("</repomd>\n")
	x.files["repodata/repomd.xml"] = repomd.Bytes()
	return x, nil
}

const xmlStart = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Get returns an index file by its path.
func (x *Index) Get(path string) ([]byte, bool) {
	data, ok := x.files[path]
	return data, ok
}

// Size is about how much memory the index uses.
func (x *Index) Size() int {
	n := 0
	for _, f := range x.files {
		n += len(f)
	}
	return n
}
