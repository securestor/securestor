package scanner

import (
	"errors"
	"io"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// helmFacts is what a manifest or values file says, however its YAML is written: on one
// line ({privileged: true}), as the first key of a list item, with quoted keys or with
// trailing comments. The line patterns in helm_scanner.go cannot see all of those.
type helmFacts struct {
	complete bool // the whole document could be read, not only single lines

	apiVersion, kind                                     string
	privileged, escalation, rootUser, automount          bool
	hostPath, limits, dangerousCaps                      bool
	wildcardRBAC, secretsAccess, clusterAdmin, tagLatest bool
	hostNamespace                                        string // hostNetwork, hostPID or hostIPC
	images                                               []string
	credentials                                          [][2]string // key, value
}

const (
	// helmPlaceholder stands in for a template action, whose value is unknown here.
	helmPlaceholder = "HELMTEMPLATE"
	// helmLineBudget bounds the single lines read per chart when a document as a whole
	// is not valid YAML before rendering.
	helmLineBudget = 100_000
)

var (
	helmAction       = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	helmActionLine   = regexp.MustCompile(`(?m)^[ \t]*(?:` + helmPlaceholder + `[ \t\r]*)+$`)
	helmCredential   = regexp.MustCompile(`(?i)^(password|passwd|secret|token|apiKey|api_key|accessKey|secretKey|privateKey)$`)
	helmCredentialOK = regexp.MustCompile(`^[^"'\s#]{8,}$`)
	helmDangerCap    = regexp.MustCompile(`^(CAP_)?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|NET_RAW|ALL)$`)
)

// readHelmYAML reads a document as YAML. Template actions are replaced by a placeholder
// first; lines that hold nothing else (if, range, include) are blanked. When the rest is
// still not valid YAML, each line is read by itself.
func readHelmYAML(content string, lineBudget *int) *helmFacts {
	f := &helmFacts{}
	content = helmAction.ReplaceAllStringFunc(content, func(a string) string {
		return helmPlaceholder + strings.Repeat("\n", strings.Count(a, "\n"))
	})
	content = helmActionLine.ReplaceAllString(content, "")

	dec := yaml.NewDecoder(strings.NewReader(content))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			f.complete = errors.Is(err, io.EOF)
			break
		}
		if f.kind == "" && len(doc.Content) == 1 && doc.Content[0].Kind == yaml.MappingNode {
			top := doc.Content[0].Content
			for i := 0; i+1 < len(top); i += 2 {
				switch top[i].Value {
				case "apiVersion":
					f.apiVersion = top[i+1].Value
				case "kind":
					f.kind = top[i+1].Value
				}
			}
		}
		f.walk(&doc)
	}
	if f.complete {
		return f
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || !strings.Contains(line, ":") {
			continue
		}
		if *lineBudget <= 0 {
			break
		}
		*lineBudget--
		var one yaml.Node
		if yaml.Unmarshal([]byte(line), &one) == nil {
			f.walk(&one)
		}
	}
	return f
}

// walk collects the facts below a node. Aliases are not followed: the anchor they point
// to is part of the same document and is read there.
func (f *helmFacts) walk(n *yaml.Node) {
	if n.Kind != yaml.MappingNode {
		for _, c := range n.Content {
			f.walk(c)
		}
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		f.setting(n.Content[i].Value, n.Content[i+1])
		f.walk(n.Content[i+1])
	}
}

func (f *helmFacts) setting(key string, v *yaml.Node) {
	switch key {
	case "privileged":
		f.privileged = f.privileged || yamlBool(v, true)
	case "allowPrivilegeEscalation":
		f.escalation = f.escalation || yamlBool(v, true)
	case "hostNetwork", "hostPID", "hostIPC":
		if f.hostNamespace == "" && yamlBool(v, true) {
			f.hostNamespace = key
		}
	case "hostPath":
		f.hostPath = f.hostPath || v.Kind == yaml.MappingNode
	case "runAsUser":
		f.rootUser = f.rootUser || v.Kind == yaml.ScalarNode && v.Value == "0"
	case "runAsNonRoot":
		f.rootUser = f.rootUser || yamlBool(v, false)
	case "automountServiceAccountToken":
		f.automount = f.automount || yamlBool(v, true)
	case "limits":
		f.limits = true
	case "capabilities":
		for i := 0; v.Kind == yaml.MappingNode && i+1 < len(v.Content); i += 2 {
			if v.Content[i].Value == "add" {
				f.dangerousCaps = f.dangerousCaps || listHas(v.Content[i+1], helmDangerCap.MatchString)
			}
		}
	case "verbs", "resources", "apiGroups":
		f.wildcardRBAC = f.wildcardRBAC || listHas(v, func(s string) bool { return s == "*" })
		if key == "resources" {
			f.secretsAccess = f.secretsAccess || listHas(v, func(s string) bool { return s == "secrets" || strings.HasPrefix(s, "secrets/") })
		}
	case "roleRef":
		for i := 0; v.Kind == yaml.MappingNode && i+1 < len(v.Content); i += 2 {
			if v.Content[i].Value == "name" && v.Content[i+1].Value == "cluster-admin" {
				f.clusterAdmin = true
			}
		}
	case "image":
		if v.Kind == yaml.ScalarNode && v.Value != "" && v.Tag == "!!str" && !strings.ContainsAny(v.Value, " \t\n{}") && !strings.Contains(v.Value, helmPlaceholder) {
			f.images = append(f.images, v.Value)
		}
	case "tag":
		f.tagLatest = f.tagLatest || v.Kind == yaml.ScalarNode && v.Value == "latest"
	}
	if v.Kind == yaml.ScalarNode && helmCredential.MatchString(key) && helmCredentialOK.MatchString(v.Value) {
		f.credentials = append(f.credentials, [2]string{key, v.Value})
	}
}

// yamlBool reports whether an unquoted value is the given boolean. Helm reads YAML 1.1,
// where yes and on are booleans too.
func yamlBool(n *yaml.Node, want bool) bool {
	if n.Kind != yaml.ScalarNode || n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		return false
	}
	switch strings.ToLower(n.Value) {
	case "true", "yes", "on", "y":
		return want
	case "false", "no", "off", "n":
		return !want
	}
	return false
}

func listHas(n *yaml.Node, match func(string) bool) bool {
	if n.Kind != yaml.SequenceNode {
		return false
	}
	for _, c := range n.Content {
		if c.Kind == yaml.ScalarNode && match(c.Value) {
			return true
		}
	}
	return false
}
