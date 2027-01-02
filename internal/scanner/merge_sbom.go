package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// ErrNotMergeable means that an SBOM can only be matched on its own.
var ErrNotMergeable = errors.New("the SBOM cannot be merged with others")

// MergedSBOM holds the packages of many SBOMs, each different one once, to match
// them in one run: Grype needs seconds to open its database, whatever the input.
//
// The relations between packages are left out. Grype uses them only to drop
// findings, so a merged run can find more than one run for each SBOM, not less.
// Packages depend on the Linux distribution they are from, so all SBOMs in one
// MergedSBOM must be of the same one (SBOMPackages.Distro).
type MergedSBOM struct {
	components []json.RawMessage
	index      map[string]int
}

// SBOMPackages is what an SBOM adds to a merged one.
type SBOMPackages struct {
	Distro     string   // the operating system component, "" without one
	components []string // as Grype reads them, without what differs between copies
}

type cdxComponent = map[string]json.RawMessage

// ReadSBOMPackages reads the packages that Grype would match in the document.
func ReadSBOMPackages(document []byte) (*SBOMPackages, error) {
	var doc struct {
		Format     string          `json:"bomFormat"`
		Components *[]cdxComponent `json:"components"`
		Metadata   struct {
			Component cdxComponent `json:"component"`
		} `json:"metadata"`
	}
	if json.Unmarshal(document, &doc) != nil || doc.Format != "CycloneDX" || doc.Components == nil {
		return nil, ErrNotMergeable // SPDX, XML or damaged
	}
	out := &SBOMPackages{}
	for _, c := range *doc.Components {
		if text(c["type"]) == "operating-system" { // the first counts
			delete(c, "bom-ref")
			distro, err := inOrder(c)
			if err != nil {
				return nil, err
			}
			out.Distro = distro
			break
		}
	}
	if err := out.add(*doc.Components); err != nil {
		return nil, err
	}
	if doc.Metadata.Component != nil {
		if err := out.add([]cdxComponent{doc.Metadata.Component}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (p *SBOMPackages) add(list []cdxComponent) error {
	for _, c := range list {
		var nested []cdxComponent
		if raw, ok := c["components"]; ok && json.Unmarshal(raw, &nested) != nil {
			return ErrNotMergeable
		}
		switch text(c["type"]) {
		case "operating-system", "container", "file":
			// not packages, but there can be packages in them
		case "application", "framework", "library", "machine-learning-model", "firmware":
			b, err := matchable(c)
			if err != nil {
				return err
			}
			p.components = append(p.components, b)
		default:
			// Syft skips the other types; a new one may be read one day
			return ErrNotMergeable
		}
		if err := p.add(nested); err != nil {
			return err
		}
	}
	return nil
}

// matchable returns the component without what matching does not use and what
// differs between two copies of one package, such as the place it was found.
func matchable(c cdxComponent) (string, error) {
	out := cdxComponent{}
	for key, value := range c {
		switch key {
		case "bom-ref", "components", "licenses", "description", "copyright", "evidence", "hashes", "properties":
		default:
			out[key] = value
		}
	}
	if raw, ok := c["properties"]; ok {
		var all, keep []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		}
		if json.Unmarshal(raw, &all) != nil {
			return "", ErrNotMergeable
		}
		for _, p := range all {
			if !strings.HasPrefix(p.Name, "syft:location:") && p.Name != "syft:metadata:installedSize" {
				keep = append(keep, p)
			}
		}
		if len(keep) > 0 {
			b, err := json.Marshal(keep)
			if err != nil {
				return "", ErrNotMergeable
			}
			out["properties"] = b
		}
	}
	return inOrder(out)
}

// inOrder returns the component with all fields in order, so that it is the
// same text whatever tool wrote it.
func inOrder(c cdxComponent) (string, error) {
	out := make(map[string]any, len(c))
	for key, raw := range c {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if d.Decode(&v) != nil {
			return "", ErrNotMergeable
		}
		out[key] = v
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", ErrNotMergeable
	}
	return string(b), nil
}

func text(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// Add adds the packages and returns their places, for Findings.
func (m *MergedSBOM) Add(p *SBOMPackages) []int {
	if m.index == nil {
		m.index = map[string]int{}
	}
	places := make([]int, 0, len(p.components))
	for _, c := range p.components {
		i, ok := m.index[c]
		if !ok {
			i = len(m.components)
			m.index[c] = i
			// Grype reports the package under its bom-ref
			m.components = append(m.components, json.RawMessage(`{"bom-ref":"`+mergedRef(i)+`",`+c[1:]))
		}
		places = append(places, i)
	}
	return places
}

// Len is the number of different packages.
func (m *MergedSBOM) Len() int { return len(m.components) }

func mergedRef(i int) string { return "merged-" + strconv.Itoa(i) }

// Document is the SBOM to match, for the distribution of the packages in it.
func (m *MergedSBOM) Document(distro string) ([]byte, error) {
	list := m.components
	if distro != "" {
		list = append([]json.RawMessage{json.RawMessage(distro)}, list...)
	}
	return json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": list})
}

// Findings sorts what was found in the document by the place of the package.
func (m *MergedSBOM) Findings(found []Vulnerability) (map[int][]Vulnerability, error) {
	out := map[int][]Vulnerability{}
	for _, v := range found {
		number, ok := strings.CutPrefix(v.PackageRef, "merged-")
		i, err := strconv.Atoi(number)
		if !ok || err != nil || i < 0 || i >= len(m.components) {
			return nil, errors.New("a finding in the merged SBOM names no package in it")
		}
		out[i] = append(out[i], v)
	}
	return out, nil
}
