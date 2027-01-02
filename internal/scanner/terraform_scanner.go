package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"

	"github.com/securestor/securestor/internal/tfmodule"
	"github.com/securestor/securestor/internal/toolenv"
)

// TerraformScanner checks the configuration of a Terraform or OpenTofu module with Trivy, and
// reports what runs programs on the computer that uses the module.
//
// Trivy downloads the modules that a configuration calls, from any address, and follows paths out
// of the folder. So it gets a copy without calls of anything but the module's own folders.
type TerraformScanner struct{ trivy string }

const (
	terraformScannerName = "Terraform Module Scanner"

	tfMaxFileBytes = 1 << 20
	tfMaxTotal     = 16 << 20
	tfMaxFindings  = 50 // of this scanner's own
)

// NewTerraformScanner creates the scanner for Terraform modules.
func NewTerraformScanner() *TerraformScanner { return &TerraformScanner{trivy: "trivy"} }

func (s *TerraformScanner) Name() string             { return terraformScannerName }
func (s *TerraformScanner) SupportedTypes() []string { return []string{"terraform"} }
func (s *TerraformScanner) Supports(t string) bool   { return t == "terraform" }
func (s *TerraformScanner) IsAvailable() bool {
	_, err := exec.LookPath(s.trivy)
	return err == nil
}

func (s *TerraformScanner) Scan(ctx context.Context, artifactPath, artifactType string) (*ScanResult, error) {
	start := time.Now()
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open module: %w", err)
	}
	defer f.Close()
	if tfmodule.IsZip(f) { // a provider has no configuration
		return &ScanResult{
			ScannerName: s.Name(), ScannerVersion: "1.0.0", ArtifactType: artifactType, Vulnerabilities: []Vulnerability{},
			Summary: calculateSummary(nil), ScanDuration: time.Since(start).Seconds(),
		}, nil
	}
	dir, err := os.MkdirTemp("", "terraform-scan-")
	if err != nil {
		return nil, fmt.Errorf("stage module: %w", err)
	}
	defer os.RemoveAll(dir)
	m, err := stageTerraform(ctx, f, dir)
	if err != nil {
		return nil, fmt.Errorf("read module: %w", err)
	}

	cmd := toolenv.Command(ctx, s.trivy, "config", "--format", "json", "--quiet",
		"--misconfig-scanners", "terraform", "--skip-check-update", "--skip-version-check", dir)
	// The copy calls nothing outside. In case Trivy still finds something to fetch, it cannot.
	const nowhere = "http://127.0.0.1:1"
	cmd.Env = append(cmd.Env, "GIT_ALLOW_PROTOCOL=none", "HTTP_PROXY="+nowhere, "HTTPS_PROXY="+nowhere, "ALL_PROXY="+nowhere,
		"http_proxy="+nowhere, "https_proxy="+nowhere, "all_proxy="+nowhere, "NO_PROXY=", "no_proxy=")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trivy timed out: %w", ctx.Err())
		}
		return nil, fmt.Errorf("trivy failed: %w, stderr: %.2000s", err, stderr.String())
	}
	found, err := parseTrivyConfig(stdout.Bytes())
	if err != nil {
		return nil, fmt.Errorf("read the Trivy report: %w", err)
	}
	vulns := append(found, m.findings...)
	if vulns == nil {
		vulns = []Vulnerability{}
	}
	return &ScanResult{
		ScannerName: s.Name(), ScannerVersion: "1.0.0", ArtifactType: artifactType,
		Vulnerabilities: vulns, Summary: calculateSummary(vulns), ScanDuration: time.Since(start).Seconds(),
		Metadata: map[string]interface{}{"tool": "trivy", "files": m.files, "external_modules": m.external},
	}, nil
}

// terraformScanType is the type to scan a file of a Terraform repository as: a provider, which is a
// .zip file, is a program and not configuration.
func terraformScanType(artifactPath, artifactType string) string {
	if artifactType != "terraform" {
		return artifactType
	}
	f, err := os.Open(artifactPath)
	if err != nil {
		return artifactType // the scanners report it
	}
	defer f.Close()
	if tfmodule.IsZip(f) {
		return "generic"
	}
	return artifactType
}

type stagedTerraform struct {
	files    int
	external []string // modules it calls that are not part of it, and so are not checked
	findings []Vulnerability
}

// stageTerraform writes the module's configuration files to dir, without calls of other modules.
func stageTerraform(ctx context.Context, src io.Reader, dir string) (*stagedTerraform, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out, total, external := &stagedTerraform{}, int64(0), map[string]bool{}
	err = tfmodule.Walk(src, func(name string, size int64, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !tfmodule.IsConfig(name) || notUsed(name) {
			return nil
		}
		if total += size; total > tfMaxTotal {
			return errors.New("its configuration is larger than the server scans")
		}
		var text []byte
		err := errors.New("it is larger than 1 MB")
		if size <= tfMaxFileBytes {
			if text, err = io.ReadAll(r); err != nil {
				return err
			}
		}
		f := &tfFile{name: name, out: out, external: external}
		switch {
		case err != nil:
		case strings.HasSuffix(name, ".json"):
			text, err = f.json(text)
		default:
			text, err = f.hcl(text)
		}
		if err != nil {
			if len(out.findings) >= tfMaxFindings {
				return nil
			}
			out.findings = append(out.findings, Vulnerability{
				ID: "TF-SYNTAX", Severity: "MEDIUM", Title: "A configuration file could not be read",
				Description: fmt.Sprintf("%s was not checked: %.300v", name, err), Package: name,
			})
			return nil
		}
		out.files++
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return err
		}
		return root.WriteFile(name, text, 0o600)
	})
	for source := range external {
		out.external = append(out.external, source)
	}
	sort.Strings(out.external)
	return out, err
}

// notUsed are folders that a caller of the module does not use, and hidden ones.
func notUsed(name string) bool {
	for _, part := range strings.Split(path.Dir(name), "/") {
		if part == "examples" || part == "example" || part == "tests" || part == "test" || part != "." && strings.HasPrefix(part, ".") {
			return true
		}
	}
	return false
}

type tfFile struct {
	name     string
	out      *stagedTerraform
	external map[string]bool
}

// own reports whether a module address is a folder of this module.
func (f *tfFile) own(source string) bool {
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") || strings.ContainsAny(source, "\\?%$:") {
		return false
	}
	target := path.Join(path.Dir(f.name), source)
	return target != ".." && !strings.HasPrefix(target, "../")
}

func (f *tfFile) skip(source string) {
	if len(f.external) < 100 {
		f.external[fmt.Sprintf("%.200s", source)] = true
	}
}

func (f *tfFile) runs(what string, line int) {
	if len(f.out.findings) >= tfMaxFindings {
		return
	}
	where := f.name
	if line > 0 {
		where = fmt.Sprintf("%s:%d", f.name, line)
	}
	f.out.findings = append(f.out.findings, Vulnerability{
		ID: "TF-EXEC", Severity: "MEDIUM", Title: "The module runs a program on the computer that uses it",
		Description: where + ": " + what + " runs a program with the rights of whoever runs Terraform. Check that it is expected.",
		Package:     where,
	})
}

// checkNesting refuses what would exhaust the stack of the parser, which calls itself for each
// level. That would end the whole process.
func checkNesting(text []byte) error {
	const maxDepth, maxChain = 200, 20_000
	closes := map[hclsyntax.TokenType]hclsyntax.TokenType{
		hclsyntax.TokenOBrace: hclsyntax.TokenCBrace, hclsyntax.TokenOBrack: hclsyntax.TokenCBrack,
		hclsyntax.TokenOParen: hclsyntax.TokenCParen, hclsyntax.TokenOQuote: hclsyntax.TokenCQuote,
		hclsyntax.TokenOHeredoc: hclsyntax.TokenCHeredoc, hclsyntax.TokenTemplateInterp: hclsyntax.TokenTemplateSeqEnd,
		hclsyntax.TokenTemplateControl: hclsyntax.TokenTemplateSeqEnd,
	}
	tokens, _ := hclsyntax.LexConfig(text, "", hcl.InitialPos) // the parser reports the errors
	var open []hclsyntax.TokenType
	chain := 0
	for _, t := range tokens {
		switch t.Type {
		case hclsyntax.TokenQuestion, hclsyntax.TokenBang, hclsyntax.TokenMinus, hclsyntax.TokenTemplateControl:
			chain++ // these can nest without brackets
		}
		if end, ok := closes[t.Type]; ok {
			open = append(open, end)
		} else if n := len(open); n > 0 && t.Type == open[n-1] {
			open = open[:n-1]
		} else {
			switch t.Type {
			case hclsyntax.TokenCBrace, hclsyntax.TokenCBrack, hclsyntax.TokenCParen, hclsyntax.TokenCQuote, hclsyntax.TokenCHeredoc, hclsyntax.TokenTemplateSeqEnd:
				return fmt.Errorf("unexpected %.10q in line %d", t.Bytes, t.Range.Start.Line)
			}
		}
		if len(open) > maxDepth || chain > maxChain {
			return errors.New("it is nested too deeply")
		}
	}
	return nil
}

func (f *tfFile) hcl(text []byte) (_ []byte, err error) {
	defer func() { // an error of the parser must not end the server
		if r := recover(); r != nil {
			err = fmt.Errorf("the parser failed: %.100v", r)
		}
	}()
	if err := checkNesting(text); err != nil {
		return nil, err
	}
	file, diags := hclwrite.ParseConfig(text, f.name, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, errors.New(diags.Error())
	}
	line := func(b *hclwrite.Block) int { // tokens have no positions
		at := bytes.Index(text, bytes.TrimSpace(b.BuildTokens(nil).Bytes()))
		if at < 0 {
			return 0
		}
		return 1 + bytes.Count(text[:at], []byte("\n"))
	}
	for _, b := range file.Body().Blocks() {
		switch labels := b.Labels(); {
		case b.Type() == "module":
			if source := hclSource(b.Body().GetAttribute("source")); !f.own(source) {
				f.skip(source)
				file.Body().RemoveBlock(b)
			}
		case b.Type() == "data" && len(labels) > 0 && labels[0] == "external":
			f.runs(`the data source "external"`, line(b))
		case b.Type() == "resource":
			for _, p := range b.Body().Blocks() {
				if l := p.Labels(); p.Type() == "provisioner" && len(l) > 0 && l[0] == "local-exec" {
					f.runs(`the provisioner "local-exec"`, line(p))
				}
			}
		}
	}
	return file.Bytes(), nil
}

// hclSource returns the text of a plain string, and something that is no folder for the rest.
func hclSource(a *hclwrite.Attribute) string {
	if a == nil {
		return "(none)"
	}
	text := strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes()))
	if inner := strings.TrimSuffix(strings.TrimPrefix(text, `"`), `"`); len(inner) == len(text)-2 && !strings.ContainsAny(inner, "\"\n") {
		return inner
	}
	return "(expression) " + text
}

// json does the same for the JSON syntax, where a block can be an object or a list of them.
func (f *tfFile) json(text []byte) ([]byte, error) {
	var doc map[string]any
	if err := json.Unmarshal(text, &doc); err != nil {
		return nil, err
	}
	for _, calls := range objects(doc["module"]) {
		for name, call := range calls {
			for _, c := range objects(call) {
				source, _ := c["source"].(string)
				if !f.own(source) {
					f.skip(source)
					delete(calls, name)
				}
			}
		}
	}
	for _, data := range objects(doc["data"]) {
		if data["external"] != nil {
			f.runs(`the data source "external"`, 0)
		}
	}
	for _, types := range objects(doc["resource"]) {
		for _, named := range types {
			for _, resources := range objects(named) {
				for _, resource := range resources {
					for _, r := range objects(resource) {
						for _, p := range objects(r["provisioner"]) {
							if p["local-exec"] != nil {
								f.runs(`the provisioner "local-exec"`, 0)
							}
						}
					}
				}
			}
		}
	}
	return json.Marshal(doc)
}

func objects(v any) []map[string]any {
	switch v := v.(type) {
	case map[string]any:
		return []map[string]any{v}
	case []any:
		var out []map[string]any
		for _, e := range v {
			out = append(out, objects(e)...)
		}
		return out
	}
	return nil
}

func parseTrivyConfig(report []byte) ([]Vulnerability, error) {
	var doc struct {
		Results []struct {
			Target            string
			Misconfigurations []struct {
				ID, Title, Description, Message, Resolution, Severity, PrimaryURL string
				References                                                        []string
				CauseMetadata                                                     struct {
					Resource  string
					StartLine int
				}
			}
		}
	}
	if err := decodeFirstJSONObject(report, &doc); err != nil {
		return nil, err
	}
	var out []Vulnerability
	for _, r := range doc.Results {
		for _, m := range r.Misconfigurations {
			where := r.Target
			if m.CauseMetadata.StartLine > 0 {
				where = fmt.Sprintf("%s:%d", r.Target, m.CauseMetadata.StartLine)
			}
			text := where
			if m.CauseMetadata.Resource != "" {
				text += " (" + m.CauseMetadata.Resource + ")"
			}
			text += ": " + strings.TrimSpace(m.Message)
			if m.Resolution != "" {
				text += ". Fix: " + m.Resolution
			}
			refs := m.References
			if len(refs) == 0 && m.PrimaryURL != "" {
				refs = []string{m.PrimaryURL}
			}
			out = append(out, Vulnerability{
				ID: m.ID, Severity: normalizeSeverity(m.Severity), Title: m.Title, Description: text, Package: where, References: refs,
			})
		}
	}
	return out, nil
}
