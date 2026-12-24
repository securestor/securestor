// Package sbom parses and validates Software Bills of Materials (CycloneDX and SPDX JSON)
// and locates them inside uploaded archives. It has no I/O beyond reading the archive it
// is given and enforces hard size limits so untrusted documents cannot exhaust memory.
package sbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Supported document formats.
const (
	FormatCycloneDX = "cyclonedx"
	FormatSPDX      = "spdx"
)

const (
	// MaxDocumentBytes bounds a single SBOM document.
	MaxDocumentBytes = 20 << 20
	// MaxComponents bounds the number of unique components kept from a document.
	MaxComponents = 100000

	maxNestingDepth = 32
)

var (
	// ErrInvalid means the document is not a usable CycloneDX or SPDX JSON SBOM.
	ErrInvalid = errors.New("invalid sbom")
	// ErrTooLarge means the document exceeds MaxDocumentBytes or MaxComponents.
	ErrTooLarge = errors.New("sbom too large")
	// ErrNotFound means no SBOM was found in the archive.
	ErrNotFound = errors.New("no sbom found")
)

var cycloneDXSpecRe = regexp.MustCompile(`^1\.(?:[2-9]|[1-9][0-9]+)$`)

// Component is one software component listed in an SBOM.
type Component struct {
	Name     string   `json:"name"`
	Version  string   `json:"version,omitempty"`
	PURL     string   `json:"purl,omitempty"`
	Type     string   `json:"type,omitempty"`
	Supplier string   `json:"supplier,omitempty"`
	Licenses []string `json:"licenses,omitempty"`
}

// Document is the validated, normalised view of an SBOM.
type Document struct {
	Format      string
	SpecVersion string
	SHA256      string
	Size        int
	Components  []Component
	// MissingVersion and MissingPURL count components that vulnerability matching cannot
	// identify reliably.
	MissingVersion int
	MissingPURL    int
}

// Parse validates data as a CycloneDX (1.2+) or SPDX 2.x JSON document and extracts its
// unique components. It never trusts document-supplied counts or sizes.
func Parse(data []byte) (*Document, error) {
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("%w: document exceeds %d MiB", ErrTooLarge, MaxDocumentBytes>>20)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))

	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("%w: not valid JSON", ErrInvalid)
	}

	var (
		doc *Document
		err error
	)
	switch {
	case probe.BomFormat != "":
		doc, err = parseCycloneDX(data, probe.BomFormat, probe.SpecVersion)
	case probe.SPDXVersion != "":
		doc, err = parseSPDX(data, probe.SPDXVersion)
	default:
		return nil, fmt.Errorf("%w: expected a CycloneDX (bomFormat) or SPDX (spdxVersion) JSON document", ErrInvalid)
	}
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	doc.SHA256 = hex.EncodeToString(sum[:])
	doc.Size = len(data)
	return doc, nil
}

type cdxDoc struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl"`
	Publisher string `json:"publisher"`
	Supplier  *struct {
		Name string `json:"name"`
	} `json:"supplier"`
	Licenses   []cdxLicense   `json:"licenses"`
	Components []cdxComponent `json:"components"`
}

type cdxLicense struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

func parseCycloneDX(data []byte, bomFormat, specVersion string) (*Document, error) {
	if bomFormat != "CycloneDX" {
		return nil, fmt.Errorf("%w: bomFormat must be \"CycloneDX\"", ErrInvalid)
	}
	if !cycloneDXSpecRe.MatchString(specVersion) {
		return nil, fmt.Errorf("%w: unsupported CycloneDX specVersion %q (1.2 or newer is required)", ErrInvalid, specVersion)
	}
	var raw cdxDoc
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: malformed CycloneDX components", ErrInvalid)
	}

	b := newBuilder()
	var walk func(cs []cdxComponent, depth int) error
	walk = func(cs []cdxComponent, depth int) error {
		if depth > maxNestingDepth {
			return fmt.Errorf("%w: components are nested more than %d levels deep", ErrInvalid, maxNestingDepth)
		}
		for _, c := range cs {
			supplier := c.Publisher
			if c.Supplier != nil && c.Supplier.Name != "" {
				supplier = c.Supplier.Name
			}
			var licenses []string
			for _, l := range c.Licenses {
				switch {
				case l.Expression != "":
					licenses = append(licenses, l.Expression)
				case l.License != nil && l.License.ID != "":
					licenses = append(licenses, l.License.ID)
				case l.License != nil && l.License.Name != "":
					licenses = append(licenses, l.License.Name)
				}
			}
			if err := b.add(Component{Name: c.Name, Version: c.Version, PURL: c.PURL, Type: c.Type, Supplier: supplier, Licenses: licenses}); err != nil {
				return err
			}
			if err := walk(c.Components, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(raw.Components, 1); err != nil {
		return nil, err
	}
	return b.finish(FormatCycloneDX, specVersion)
}

type spdxDoc struct {
	SPDXID        string   `json:"SPDXID"`
	Describes     []string `json:"documentDescribes"`
	Relationships []struct {
		From string `json:"spdxElementId"`
		Type string `json:"relationshipType"`
		To   string `json:"relatedSpdxElement"`
	} `json:"relationships"`
	Packages []struct {
		SPDXID           string `json:"SPDXID"`
		Name             string `json:"name"`
		VersionInfo      string `json:"versionInfo"`
		Supplier         string `json:"supplier"`
		LicenseConcluded string `json:"licenseConcluded"`
		LicenseDeclared  string `json:"licenseDeclared"`
		ExternalRefs     []struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

// subject is the ID of the one element the document is about; empty when it
// names none or several.
func (d *spdxDoc) subject() string {
	ids := map[string]bool{}
	for _, id := range d.Describes {
		ids[id] = true
	}
	for _, r := range d.Relationships {
		if r.Type == "DESCRIBES" && r.From == d.SPDXID {
			ids[r.To] = true
		}
	}
	if len(ids) != 1 {
		return ""
	}
	for id := range ids {
		return id
	}
	return ""
}

func parseSPDX(data []byte, spdxVersion string) (*Document, error) {
	if !strings.HasPrefix(spdxVersion, "SPDX-2.") {
		return nil, fmt.Errorf("%w: unsupported spdxVersion %q (SPDX 2.x JSON is required)", ErrInvalid, spdxVersion)
	}
	var raw spdxDoc
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: malformed SPDX packages", ErrInvalid)
	}

	b := newBuilder()
	subject := raw.subject()
	for _, p := range raw.Packages {
		var purl string
		for _, r := range p.ExternalRefs {
			if strings.EqualFold(r.ReferenceType, "purl") && r.ReferenceLocator != "" {
				purl = r.ReferenceLocator
				break
			}
		}
		// What the document is about, such as the scanned file, is not one of
		// its components. CycloneDX keeps it apart, in metadata.component.
		if purl == "" && subject != "" && p.SPDXID == subject && len(raw.Packages) > 1 && strings.TrimSpace(p.Name) != "" {
			continue
		}
		var licenses []string
		for _, l := range []string{p.LicenseConcluded, p.LicenseDeclared} {
			if l != "" && l != "NOASSERTION" && l != "NONE" {
				licenses = append(licenses, l)
				break
			}
		}
		supplier := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(p.Supplier, "Organization:"), "Person:"))
		if supplier == "NOASSERTION" {
			supplier = ""
		}
		if err := b.add(Component{Name: p.Name, Version: p.VersionInfo, PURL: purl, Supplier: supplier, Licenses: licenses}); err != nil {
			return nil, err
		}
	}
	return b.finish(FormatSPDX, strings.TrimPrefix(spdxVersion, "SPDX-"))
}

// builder collects components, rejecting unnamed ones and de-duplicating the rest.
type builder struct {
	seen  map[string]struct{}
	comps []Component
	total int
	doc   Document
}

func newBuilder() *builder { return &builder{seen: map[string]struct{}{}} }

func (b *builder) add(c Component) error {
	c.Name, c.Version, c.PURL = strings.TrimSpace(c.Name), strings.TrimSpace(c.Version), strings.TrimSpace(c.PURL)
	b.total++
	if c.Name == "" {
		return fmt.Errorf("%w: component %d has no name", ErrInvalid, b.total)
	}
	key := c.PURL
	if key == "" {
		key = c.Name + "@" + c.Version
	}
	if _, dup := b.seen[key]; dup {
		return nil
	}
	if len(b.comps) >= MaxComponents {
		return fmt.Errorf("%w: more than %d unique components", ErrTooLarge, MaxComponents)
	}
	b.seen[key] = struct{}{}
	if c.Version == "" {
		b.doc.MissingVersion++
	}
	if c.PURL == "" {
		b.doc.MissingPURL++
	}
	b.comps = append(b.comps, c)
	return nil
}

func (b *builder) finish(format, spec string) (*Document, error) {
	if len(b.comps) == 0 {
		return nil, fmt.Errorf("%w: the SBOM lists no components", ErrInvalid)
	}
	sort.SliceStable(b.comps, func(i, j int) bool {
		if b.comps[i].Name != b.comps[j].Name {
			return b.comps[i].Name < b.comps[j].Name
		}
		return b.comps[i].Version < b.comps[j].Version
	})
	b.doc.Format, b.doc.SpecVersion, b.doc.Components = format, spec, b.comps
	return &b.doc, nil
}
