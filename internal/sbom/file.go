package sbom

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
)

// fileSearchLimit is how much of a JSON file is read to find out whether it
// is an SBOM. Generators write the format near the start.
const fileSearchLimit = 64 << 20

// IsFile reports whether the file at path is an SBOM: CycloneDX (JSON or
// XML), SPDX 2 (JSON or tag-value) or Syft's own format. Syft lists no
// packages in such a file, so scanners must read it as an SBOM.
func IsFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	if mark, _ := r.Peek(3); string(mark) == "\xef\xbb\xbf" {
		_, _ = r.Discard(3)
	}
	head, err := r.Peek(4096)
	if err != nil && err != io.EOF {
		return false, err
	}
	head = bytes.TrimSpace(head)
	switch {
	case bytes.HasPrefix(head, []byte("{")):
		return isJSON(io.LimitReader(r, fileSearchLimit)), nil
	case bytes.HasPrefix(head, []byte("<")):
		return bytes.Contains(head, []byte("<bom")) && bytes.Contains(head, []byte("cyclonedx.org/schema/bom")), nil
	}
	for _, line := range strings.Split(string(head), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strings.HasPrefix(line, "SPDXVersion:"), nil // the first entry of a document
	}
	return false, nil
}

// isJSON looks for the field that names the format, at the top level only.
func isJSON(r io.Reader) bool {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return false
		}
		var text string
		switch key {
		case "bomFormat":
			return json.Unmarshal(value, &text) == nil && text == "CycloneDX"
		case "spdxVersion":
			return json.Unmarshal(value, &text) == nil && strings.HasPrefix(text, "SPDX-")
		case "schema":
			var schema struct {
				URL string `json:"url"`
			}
			if json.Unmarshal(value, &schema) == nil && strings.Contains(schema.URL, "anchore/syft") {
				return true
			}
		}
	}
	return false
}
