// Package licenses classifies the licenses an SBOM declares for its components:
// it normalises common license names to SPDX identifiers, evaluates SPDX
// expressions (AND / OR / WITH) and sorts each license into a category with
// the obligations it brings and the risk it carries for redistribution.
//
// It only reads declared license data. It does not scan file contents; a
// component that declares no license is reported as such, never guessed.
package licenses

import (
	"os"
	"sort"
	"strings"
)

// Categories, from least to most restrictive.
const (
	PublicDomain    = "public_domain"
	Permissive      = "permissive"
	WeakCopyleft    = "weak_copyleft"
	StrongCopyleft  = "strong_copyleft"
	NetworkCopyleft = "network_copyleft"
	Proprietary     = "proprietary" // source-available or commercial terms
	Unknown         = "unknown"     // declared, but not a license this package knows
)

// rank orders categories by how much they restrict redistribution.
var rank = map[string]int{
	PublicDomain: 0, Permissive: 1, WeakCopyleft: 2, StrongCopyleft: 3,
	NetworkCopyleft: 4, Proprietary: 5, Unknown: 6,
}

// Risk returns the redistribution risk of a category: low, medium, high or critical.
func Risk(category string) string {
	switch category {
	case PublicDomain, Permissive:
		return "low"
	case WeakCopyleft:
		return "medium"
	case StrongCopyleft, Unknown:
		return "high"
	case NetworkCopyleft, Proprietary:
		return "critical"
	}
	return "high"
}

// Obligations lists what a category requires of a distributor, in plain words.
func Obligations(category string) []string {
	switch category {
	case Permissive:
		return []string{"Keep the copyright notice and license text"}
	case WeakCopyleft:
		return []string{"Keep the copyright notice and license text", "Publish changes to the licensed files or library"}
	case StrongCopyleft:
		return []string{"Keep the copyright notice and license text", "Distribute the complete corresponding source of derived works under the same license"}
	case NetworkCopyleft:
		return []string{"Keep the copyright notice and license text", "Offer source of derived works, including to users over a network"}
	case Proprietary:
		return []string{"Check the vendor terms: use or redistribution may be restricted"}
	case Unknown:
		return []string{"Review the license text: it is not a recognised license"}
	}
	return nil
}

var categories = map[string]string{
	// Public domain and equivalents
	"CC0-1.0": PublicDomain, "Unlicense": PublicDomain, "0BSD": PublicDomain, "WTFPL": PublicDomain,
	"CC-PDDC": PublicDomain, "PDDL-1.0": PublicDomain,

	// Permissive
	"MIT": Permissive, "MIT-0": Permissive, "X11": Permissive, "ISC": Permissive,
	"Apache-1.1": Permissive, "Apache-2.0": Permissive,
	"BSD-1-Clause": Permissive, "BSD-2-Clause": Permissive, "BSD-3-Clause": Permissive,
	"BSD-3-Clause-Clear": Permissive, "BSD-4-Clause": Permissive, "BSD-2-Clause-Patent": Permissive,
	"Zlib": Permissive, "Python-2.0": Permissive, "PSF-2.0": Permissive, "PostgreSQL": Permissive,
	"BSL-1.0": Permissive, "Artistic-2.0": Permissive, "CC-BY-3.0": Permissive, "CC-BY-4.0": Permissive,
	"OpenSSL": Permissive, "NCSA": Permissive, "UPL-1.0": Permissive, "Unicode-DFS-2016": Permissive,
	"Unicode-3.0": Permissive, "BlueOak-1.0.0": Permissive, "AFL-2.1": Permissive, "AFL-3.0": Permissive,
	"curl": Permissive, "libpng-2.0": Permissive, "Libpng": Permissive, "FTL": Permissive,
	"HPND": Permissive, "W3C": Permissive, "Ruby": Permissive, "OFL-1.1": Permissive, "JSON": Permissive,

	// Weak copyleft (file or library scoped)
	"LGPL-2.0-only": WeakCopyleft, "LGPL-2.0-or-later": WeakCopyleft,
	"LGPL-2.1-only": WeakCopyleft, "LGPL-2.1-or-later": WeakCopyleft,
	"LGPL-3.0-only": WeakCopyleft, "LGPL-3.0-or-later": WeakCopyleft,
	"MPL-1.1": WeakCopyleft, "MPL-2.0": WeakCopyleft, "MPL-2.0-no-copyleft-exception": WeakCopyleft,
	"EPL-1.0": WeakCopyleft, "EPL-2.0": WeakCopyleft, "CDDL-1.0": WeakCopyleft, "CDDL-1.1": WeakCopyleft,
	"CPL-1.0": WeakCopyleft, "EUPL-1.1": WeakCopyleft, "EUPL-1.2": WeakCopyleft,
	"CC-BY-SA-3.0": WeakCopyleft, "CC-BY-SA-4.0": WeakCopyleft, "MS-RL": WeakCopyleft,
	"OSL-3.0": StrongCopyleft,

	// Strong copyleft
	"GPL-1.0-only": StrongCopyleft, "GPL-1.0-or-later": StrongCopyleft,
	"GPL-2.0-only": StrongCopyleft, "GPL-2.0-or-later": StrongCopyleft,
	"GPL-3.0-only": StrongCopyleft, "GPL-3.0-or-later": StrongCopyleft,

	// Network copyleft
	"AGPL-1.0-only": NetworkCopyleft, "AGPL-1.0-or-later": NetworkCopyleft,
	"AGPL-3.0-only": NetworkCopyleft, "AGPL-3.0-or-later": NetworkCopyleft,
	"SSPL-1.0": NetworkCopyleft,

	// Source-available / commercial
	"BUSL-1.1": Proprietary, "Elastic-2.0": Proprietary, "CC-BY-NC-4.0": Proprietary,
	"CC-BY-NC-SA-4.0": Proprietary, "CC-BY-NC-ND-4.0": Proprietary, "Commons-Clause": Proprietary,
	"LicenseRef-Proprietary": Proprietary,
}

// aliases maps common non-SPDX spellings (lower case, as SBOM tools emit them)
// to SPDX identifiers.
var aliases = map[string]string{
	"mit license": "MIT", "the mit license": "MIT", "mit/x11": "MIT", "expat": "MIT",
	"apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache2": "Apache-2.0",
	"apache license 2.0": "Apache-2.0", "apache license, version 2.0": "Apache-2.0",
	"apache license version 2.0": "Apache-2.0", "the apache license, version 2.0": "Apache-2.0",
	"the apache software license, version 2.0": "Apache-2.0", "apache software license": "Apache-2.0",
	"asl 2.0": "Apache-2.0", "apache-2.0 license": "Apache-2.0",
	"bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause", "new bsd license": "BSD-3-Clause",
	"bsd-3": "BSD-3-Clause", "3-clause bsd license": "BSD-3-Clause", "the bsd license": "BSD-3-Clause",
	"bsd 2-clause": "BSD-2-Clause", "simplified bsd license": "BSD-2-Clause", "bsd-2": "BSD-2-Clause",
	"isc license": "ISC", "zlib license": "Zlib", "python software foundation license": "PSF-2.0",
	"public domain": "LicenseRef-Public-Domain", "the unlicense": "Unlicense", "cc0": "CC0-1.0",
	"mozilla public license 2.0": "MPL-2.0", "mpl 2.0": "MPL-2.0", "mpl-2": "MPL-2.0",
	"eclipse public license 1.0": "EPL-1.0", "eclipse public license - v 1.0": "EPL-1.0",
	"eclipse public license 2.0": "EPL-2.0", "eclipse public license - v 2.0": "EPL-2.0",
	"cddl": "CDDL-1.0", "cddl 1.1": "CDDL-1.1", "cddl+gpl license": "CDDL-1.1",
	// Deprecated SPDX ids and bare names
	"gpl": "GPL-2.0-or-later", "gpl-2.0": "GPL-2.0-only", "gpl-2.0+": "GPL-2.0-or-later", "gplv2": "GPL-2.0-only",
	"gpl-3.0": "GPL-3.0-only", "gpl-3.0+": "GPL-3.0-or-later", "gplv3": "GPL-3.0-only",
	"gnu general public license v3.0": "GPL-3.0-only", "gnu general public license v2.0": "GPL-2.0-only",
	"lgpl": "LGPL-2.1-or-later", "lgpl-2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later",
	"lgpl-3.0": "LGPL-3.0-only", "lgpl-3.0+": "LGPL-3.0-or-later", "lgplv3": "LGPL-3.0-only",
	"lgpl-2.0": "LGPL-2.0-only", "lgpl-2.0+": "LGPL-2.0-or-later",
	"gnu lesser general public license": "LGPL-2.1-or-later",
	"agpl-3.0": "AGPL-3.0-only", "agpl-3.0+": "AGPL-3.0-or-later", "agplv3": "AGPL-3.0-only",
	"gnu affero general public license v3.0": "AGPL-3.0-only",
}

var canonical = func() map[string]string {
	m := make(map[string]string, len(categories))
	for id := range categories {
		m[strings.ToLower(id)] = id
	}
	return m
}()

// Normalize returns the SPDX identifier for a single license name, or the
// trimmed input when it is not one this package knows.
func Normalize(name string) string {
	n := strings.TrimSpace(name)
	l := strings.ToLower(n)
	if id, ok := canonical[l]; ok {
		return id
	}
	if id, ok := aliases[l]; ok {
		return id
	}
	return n
}

// Category returns the category of a single SPDX identifier or license name.
func Category(id string) string {
	n := Normalize(id)
	if c, ok := categories[n]; ok {
		return c
	}
	if n == "LicenseRef-Public-Domain" {
		return PublicDomain
	}
	return Unknown
}

// Result is the classification of one declared license expression.
type Result struct {
	Expression string   // as declared
	IDs        []string // the normalised licenses it names
	Category   string   // effective category: the least restrictive OR branch, the most restrictive AND term
	Risk       string
}

// Classify evaluates a declared license or SPDX expression.
//
// For "A OR B" the distributor may pick, so the least restrictive branch
// counts; for "A AND B" both apply, so the most restrictive term counts.
// "X WITH exception" counts as X: exceptions only relax copyleft terms.
func Classify(expr string) Result {
	p := &parser{toks: tokenize(expr)}
	cat, ids := p.or()
	if cat == "" {
		cat = Unknown
	}
	return Result{Expression: strings.TrimSpace(expr), IDs: uniq(ids), Category: cat, Risk: Risk(cat)}
}

// Combine returns the effective category of a component that declares several
// licenses separately (CycloneDX lists them as alternatives in practice, but
// tools disagree): the most restrictive one, so nothing is under-reported.
func Combine(results []Result) Result {
	if len(results) == 0 {
		return Result{Category: Unknown, Risk: Risk(Unknown)}
	}
	out := results[0]
	var exprs []string
	var ids []string
	for _, r := range results {
		exprs = append(exprs, r.Expression)
		ids = append(ids, r.IDs...)
		if rank[r.Category] > rank[out.Category] {
			out.Category = r.Category
		}
	}
	out.Expression = strings.Join(exprs, ", ")
	out.IDs = uniq(ids)
	out.Risk = Risk(out.Category)
	return out
}

// Denylist is a set of licenses an organisation will not accept.
type Denylist map[string]bool

// DefaultDenylist refuses the network-copyleft licenses, whose obligations
// reach users of hosted services.
var DefaultDenylist = []string{"AGPL-1.0-only", "AGPL-1.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later", "SSPL-1.0"}

// DenylistFromEnv reads LICENSE_DENYLIST (comma-separated SPDX ids or names).
// Unset means DefaultDenylist; set to "none" or empty to deny nothing.
func DenylistFromEnv() Denylist {
	v, ok := os.LookupEnv("LICENSE_DENYLIST")
	if !ok {
		return NewDenylist(DefaultDenylist)
	}
	v = strings.TrimSpace(v)
	if v == "" || strings.EqualFold(v, "none") {
		return Denylist{}
	}
	return NewDenylist(strings.Split(v, ","))
}

// NewDenylist normalises names into a Denylist.
func NewDenylist(names []string) Denylist {
	d := Denylist{}
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			d[Normalize(n)] = true
		}
	}
	return d
}

// IDs lists the denied licenses, sorted.
func (d Denylist) IDs() []string {
	out := make([]string, 0, len(d))
	for id := range d {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Denied reports whether an expression can only be satisfied with a denied
// license: an OR expression with one acceptable branch is not denied.
func (d Denylist) Denied(expr string) (bool, []string) {
	if len(d) == 0 {
		return false, nil
	}
	p := &parser{toks: tokenize(expr), deny: d}
	ok, hit := p.orDeny()
	return !ok, uniq(hit)
}

// ---- SPDX expression parsing ----

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	f := strings.Fields(s)
	// Re-join multi-word license names ("Apache License 2.0") between operators.
	var out []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, t := range f {
		switch strings.ToUpper(t) {
		case "AND", "OR", "WITH", "(", ")":
			flush()
			out = append(out, strings.ToUpper(t))
		default:
			cur = append(cur, t)
		}
	}
	flush()
	return out
}

type parser struct {
	toks []string
	pos  int
	deny Denylist
}

func (p *parser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *parser) next() string {
	t := p.peek()
	p.pos++
	return t
}

// or: and ("OR" and)*  -> least restrictive category
func (p *parser) or() (string, []string) {
	cat, ids := p.and()
	for p.peek() == "OR" {
		p.next()
		c, i := p.and()
		ids = append(ids, i...)
		if cat == "" || (c != "" && rank[c] < rank[cat]) {
			cat = c
		}
	}
	return cat, ids
}

// and: atom ("AND" atom)* -> most restrictive category
func (p *parser) and() (string, []string) {
	cat, ids := p.atom()
	for p.peek() == "AND" {
		p.next()
		c, i := p.atom()
		ids = append(ids, i...)
		if cat == "" || rank[c] > rank[cat] {
			cat = c
		}
	}
	return cat, ids
}

func (p *parser) atom() (string, []string) {
	t := p.next()
	switch t {
	case "":
		return "", nil
	case "(":
		c, ids := p.or()
		if p.peek() == ")" {
			p.next()
		}
		return c, ids
	}
	if p.peek() == "WITH" {
		p.next()
		p.next() // the exception
	}
	id := Normalize(strings.TrimSuffix(t, "+"))
	if strings.HasSuffix(t, "+") {
		if alt := Normalize(t); alt != t {
			id = alt
		}
	}
	return Category(id), []string{id}
}

// orDeny: true when some OR branch is acceptable
func (p *parser) orDeny() (bool, []string) {
	ok, hit := p.andDeny()
	for p.peek() == "OR" {
		p.next()
		o, h := p.andDeny()
		hit = append(hit, h...)
		ok = ok || o
	}
	return ok, hit
}

// andDeny: true when every term is acceptable
func (p *parser) andDeny() (bool, []string) {
	ok, hit := p.atomDeny()
	for p.peek() == "AND" {
		p.next()
		o, h := p.atomDeny()
		hit = append(hit, h...)
		ok = ok && o
	}
	return ok, hit
}

func (p *parser) atomDeny() (bool, []string) {
	t := p.next()
	switch t {
	case "":
		return true, nil
	case "(":
		ok, hit := p.orDeny()
		if p.peek() == ")" {
			p.next()
		}
		return ok, hit
	}
	if p.peek() == "WITH" {
		p.next()
		p.next()
	}
	id := Normalize(t)
	if p.deny[id] {
		return false, []string{id}
	}
	return true, nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
