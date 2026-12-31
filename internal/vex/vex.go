// Package vex turns scan findings and risk waivers into machine-readable
// vulnerability statements: OpenVEX documents for artifacts and releases, and
// CSAF 2.0 security advisories for a product and one vulnerability. The CRA
// asks manufacturers to share information about fixed vulnerabilities and to
// say which product versions are affected; these are the formats tools read.
//
// How a finding becomes a status:
//
//	waived with a VEX justification   -> not_affected (the justification and the waiver's reason)
//	waived without a justification    -> affected (risk accepted; the reason is the action statement)
//	not waived                         -> under_investigation (a scanner hit nobody has assessed yet)
//	scanned, finding absent            -> fixed (when an earlier version had it) or not_affected
package vex

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/findings"
)

// Statuses (OpenVEX names).
const (
	StatusNotAffected        = "not_affected"
	StatusAffected           = "affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
)

// Artifact is a product (in VEX terms) the statements are about.
type Artifact struct {
	ID         uuid.UUID
	Name       string
	Version    string
	Type       string
	Checksum   string // "sha256:<hex>"
	Filename   string // as uploaded, if known
	ScannedAt  *time.Time
	RepoID     uuid.UUID
	ReleasedAt *time.Time // of the product release, when known: orders versions
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// PURL is a package URL for the artifact, spelled as other tools do.
func (a Artifact) PURL() string {
	typ := map[string]string{
		"npm": "npm", "pypi": "pypi", "maven": "maven", "docker": "oci", "helm": "helm", "nuget": "nuget", "go": "golang", "cargo": "cargo", "apt": "deb", "rpm": "rpm", "conan": "conan", "terraform": "terraform",
	}[a.Type]
	if typ == "" {
		typ = "generic"
	}
	name := url.PathEscape(a.Name)
	if typ == "maven" && strings.Contains(a.Name, ":") {
		parts := strings.SplitN(a.Name, ":", 2)
		name = url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1])
	}
	if typ == "golang" { // the module path is the namespace and the name
		name = strings.ReplaceAll(name, "%2F", "/")
	}
	if scope, rest, ok := strings.Cut(a.Name, "/"); ok && typ == "npm" { // "@scope/name"
		name = strings.ReplaceAll(url.PathEscape(scope), "@", "%40") + "/" + url.PathEscape(rest)
	}
	if typ == "pypi" {
		name = url.PathEscape(pypiSeparators.ReplaceAllString(strings.ToLower(a.Name), "-"))
	}
	if hex := a.SHA256(); typ == "oci" && hex != "" { // the digest is the version; the tag can move
		p := "pkg:oci/" + url.PathEscape(strings.ToLower(path.Base(a.Name))) + "@sha256:" + hex
		if a.Version != "" && !strings.HasPrefix(a.Version, "sha256:") {
			p += "?tag=" + url.QueryEscape(a.Version)
		}
		return p
	}
	version, epoch, qualifiers := a.Version, "", []string{}
	if typ == "deb" { // "<version>_<architecture>"
		if i := strings.LastIndexByte(version, '_'); i > 0 {
			qualifiers = append(qualifiers, "arch="+version[i+1:])
			version = version[:i]
		}
	}
	if typ == "rpm" { // "[<epoch>:]<version>-<release>.<architecture>"
		if i := strings.LastIndexByte(version, '.'); i > 0 {
			qualifiers = append(qualifiers, "arch="+version[i+1:])
			version = version[:i]
		}
		if e, rest, ok := strings.Cut(version, ":"); ok {
			epoch, version = e, rest
		}
	}
	if typ == "conan" { // "<version>[@<user>[/<channel>]]#<recipe revision>[:<package id>#<package revision>]"
		full, rest, _ := strings.Cut(version, "#")
		var owner string
		version, owner, _ = strings.Cut(full, "@")
		user, channel, _ := strings.Cut(owner, "/")
		rrev, pkg, _ := strings.Cut(rest, ":")
		_, prev, _ := strings.Cut(pkg, "#")
		for _, q := range [][2]string{{"channel", channel}, {"prev", prev}, {"rrev", rrev}, {"user", user}} {
			if q[1] != "" {
				qualifiers = append(qualifiers, q[0]+"="+url.QueryEscape(q[1]))
			}
		}
	}
	p := fmt.Sprintf("pkg:%s/%s@%s", typ, name, url.PathEscape(version))
	if hex := a.SHA256(); hex != "" {
		qualifiers = append(qualifiers, "checksum=sha256:"+hex)
	}
	if epoch != "" {
		qualifiers = append(qualifiers, "epoch="+epoch)
	}
	if len(qualifiers) > 0 {
		p += "?" + strings.Join(qualifiers, "&")
	}
	return p
}

// SHA256 returns the artifact's sha256 hex digest, if known.
func (a Artifact) SHA256() string {
	if strings.HasPrefix(a.Checksum, "sha256:") {
		return strings.TrimPrefix(a.Checksum, "sha256:")
	}
	return ""
}

// Assessment is the status of one vulnerability in one artifact.
type Assessment struct {
	VulnID        string // CVE or scanner ID
	Aliases       []string
	Title         string
	Severity      string
	Status        string
	Justification string
	Impact        string // why not affected
	Action        string // what to do (affected)
	Components    []findings.Package
	Waiver        *findings.Waiver
}

// Assess decides the status of every finding in the given artifacts' latest
// scans. The result maps artifact ID to its assessments, sorted by ID.
func Assess(rows []findings.Row, waivers []findings.Waiver, now time.Time) map[uuid.UUID][]Assessment {
	type key struct {
		artifact uuid.UUID
		vuln     string
	}
	byKey := map[key]*Assessment{}
	var order []key
	for _, r := range rows {
		k := key{r.ArtifactID, findings.FindingKey(r.CVE, r.ID)}
		if k.vuln == "" {
			continue
		}
		a := byKey[k]
		if a == nil {
			a = &Assessment{VulnID: k.vuln, Title: r.Title, Severity: findings.NormalizeSeverity(r.Severity)}
			byKey[k] = a
			order = append(order, k)
		}
		if id := findings.NormalizeID(r.ID); id != "" && id != k.vuln && !contains(a.Aliases, id) {
			a.Aliases = append(a.Aliases, id)
		}
		p := findings.Package{Name: r.Component, InstalledVersion: r.InstalledVersion, FixedVersion: r.FixedVersion}
		if p.Name != "" && !containsPkg(a.Components, p) {
			a.Components = append(a.Components, p)
		}
		if a.Waiver == nil {
			for i := range waivers {
				if waivers[i].Covers(r.CVE, r.ID, r.ArtifactID, r.RepositoryID, now) {
					w := waivers[i]
					a.Waiver = &w
					break
				}
			}
		}
	}
	out := map[uuid.UUID][]Assessment{}
	for _, k := range order {
		a := byKey[k]
		switch {
		case a.Waiver != nil && a.Waiver.VEXJustification != "":
			a.Status, a.Justification, a.Impact = StatusNotAffected, a.Waiver.VEXJustification, a.Waiver.Reason
		case a.Waiver != nil:
			a.Status = StatusAffected
			a.Action = fmt.Sprintf("Risk accepted until %s: %s", a.Waiver.ExpiresAt.UTC().Format("2006-01-02"), a.Waiver.Reason)
		default:
			a.Status = StatusUnderInvestigation
		}
		if a.Status != StatusNotAffected {
			if fix := upgradeAdvice(a.Components); fix != "" {
				if a.Action != "" {
					a.Action += ". "
				}
				a.Action += fix
			}
		}
		out[k.artifact] = append(out[k.artifact], *a)
	}
	for id := range out {
		list := out[id]
		sort.Slice(list, func(i, j int) bool { return list[i].VulnID < list[j].VulnID })
	}
	return out
}

func upgradeAdvice(pkgs []findings.Package) string {
	var parts []string
	for _, p := range pkgs {
		if p.FixedVersion != "" {
			parts = append(parts, fmt.Sprintf("%s to %s", p.Name, p.FixedVersion))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Upgrade " + strings.Join(parts, ", ")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func containsPkg(list []findings.Package, p findings.Package) bool {
	for _, v := range list {
		if v == p {
			return true
		}
	}
	return false
}

// componentNote describes where a finding was seen.
func componentNote(pkgs []findings.Package) string {
	var parts []string
	for _, p := range pkgs {
		s := p.Name
		if p.InstalledVersion != "" {
			s += " " + p.InstalledVersion
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return ""
	}
	return "Found in " + strings.Join(parts, ", ")
}
