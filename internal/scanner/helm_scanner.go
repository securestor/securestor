package scanner

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// HelmChartScanner checks a packaged Helm chart (.tgz) for Kubernetes misconfigurations,
// deprecated APIs, RBAC over-reach and supply-chain risks in its dependencies and images.
//
// The chart is read as a stream in memory, never extracted to disk, within fixed bounds
// (file count, file size, total size), so a hostile archive cannot fill the scan host.
// Templates are analysed as written: values substitution is not performed, so a setting that
// only appears through values.yaml is checked in values.yaml itself.
type HelmChartScanner struct{}

// Bounds for one chart.
const (
	helmMaxFiles     = 5_000
	helmMaxFileBytes = 4 << 20
	helmMaxTotal     = 64 << 20
	helmMaxSubcharts = 100
	helmMaxDepth     = 3 // subchart nesting followed
)

// NewHelmChartScanner creates the Helm chart scanner.
func NewHelmChartScanner() *HelmChartScanner { return &HelmChartScanner{} }

func (s *HelmChartScanner) Name() string             { return "Helm Chart Scanner" }
func (s *HelmChartScanner) SupportedTypes() []string { return []string{"helm"} }
func (s *HelmChartScanner) IsAvailable() bool        { return true }
func (s *HelmChartScanner) Supports(t string) bool   { return t == "helm" }

// HelmChart represents Chart.yaml metadata.
type HelmChart struct {
	APIVersion   string   `yaml:"apiVersion"`
	Name         string   `yaml:"name"`
	Version      string   `yaml:"version"`
	KubeVersion  string   `yaml:"kubeVersion,omitempty"`
	Description  string   `yaml:"description,omitempty"`
	AppVersion   string   `yaml:"appVersion,omitempty"`
	Deprecated   bool     `yaml:"deprecated,omitempty"`
	Keywords     []string `yaml:"keywords,omitempty"`
	Dependencies []struct {
		Name       string `yaml:"name"`
		Version    string `yaml:"version"`
		Repository string `yaml:"repository"`
	} `yaml:"dependencies,omitempty"`
}

// helmFile is one file of a chart, relative to the chart root.
type helmFile struct {
	name string
	data []byte
}

// helmChartFiles is a loaded chart: its Chart.yaml and files, plus its subcharts.
type helmChartFiles struct {
	chart     HelmChart
	root      string // path of the chart inside the outermost archive, for findings
	files     []helmFile
	subcharts []*helmChartFiles
}

func (s *HelmChartScanner) Scan(ctx context.Context, artifactPath, artifactType string) (*ScanResult, error) {
	return s.ScanWithMetadata(ctx, artifactPath, artifactType, nil)
}

func (s *HelmChartScanner) ScanWithMetadata(ctx context.Context, artifactPath, artifactType string, metadata map[string]interface{}) (*ScanResult, error) {
	start := time.Now()
	f, err := os.Open(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("open chart: %w", err)
	}
	defer f.Close()

	budget := int64(helmMaxTotal)
	chart, err := loadHelmChart(f, "", &budget, 0)
	if err != nil {
		return nil, fmt.Errorf("read chart: %w", err)
	}

	result := &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "2.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: []Vulnerability{},
		Metadata: map[string]interface{}{
			"chart_name":    chart.chart.Name,
			"chart_version": chart.chart.Version,
			"app_version":   chart.chart.AppVersion,
			"deprecated":    chart.chart.Deprecated,
		},
	}
	h := &helmScan{seen: map[string]bool{}, lines: helmLineBudget}
	h.scanChart(chart, chart.chart.Name, chart.chart.Version)
	result.Vulnerabilities = append(result.Vulnerabilities, h.vulns...)
	result.Metadata["images"] = h.imageList()
	result.Metadata["subcharts"] = h.subcharts
	if ctx.Err() != nil {
		result.Metadata[ScanErrorMetadataKey] = "the chart scan was cut short: " + ctx.Err().Error()
	}
	result.Summary = calculateSummary(result.Vulnerabilities)
	result.ScanDuration = time.Since(start).Seconds()
	return result, nil
}

// loadHelmChart reads a gzipped chart tarball. The chart root is the directory of the
// shallowest Chart.yaml; Chart.yaml files deeper down belong to unpacked subcharts.
func loadHelmChart(r io.Reader, label string, budget *int64, depth int) (*helmChartFiles, error) {
	gz, err := gzip.NewReader(bufio.NewReaderSize(r, 256<<10))
	if err != nil {
		return nil, fmt.Errorf("not a gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	type entry struct {
		name string
		data []byte
	}
	var entries []entry
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("corrupt tar: %w", err)
		}
		if count >= helmMaxFiles {
			return nil, fmt.Errorf("chart has more than %d files", helmMaxFiles)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if !safeEntryPath(name) {
			return nil, fmt.Errorf("chart entry %q escapes the chart directory", h.Name)
		}
		if h.Size > helmMaxFileBytes {
			continue // binary blobs and large files carry no template content
		}
		if *budget -= h.Size; *budget < 0 {
			return nil, fmt.Errorf("chart content exceeds %d MiB", helmMaxTotal>>20)
		}
		data, err := io.ReadAll(io.LimitReader(tr, helmMaxFileBytes))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", h.Name, err)
		}
		entries = append(entries, entry{name, data})
	}

	root := ""
	rootDepth := -1
	for _, e := range entries {
		if path.Base(e.name) == "Chart.yaml" {
			d := strings.Count(e.name, "/")
			if rootDepth == -1 || d < rootDepth {
				root, rootDepth = path.Dir(e.name), d
			}
		}
	}
	if rootDepth == -1 {
		return nil, fmt.Errorf("Chart.yaml not found")
	}

	c := &helmChartFiles{root: path.Join(label, root)}
	prefix := root + "/"
	if root == "." {
		prefix = ""
	}
	unpacked := map[string][]helmFile{} // charts/<sub>/... grouped by subchart directory
	for _, e := range entries {
		if prefix != "" && !strings.HasPrefix(e.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(e.name, prefix)
		switch {
		case rel == "Chart.yaml":
			if err := yaml.Unmarshal(e.data, &c.chart); err != nil {
				return nil, fmt.Errorf("invalid Chart.yaml: %w", err)
			}
		case strings.HasPrefix(rel, "charts/") && strings.HasSuffix(rel, ".tgz") && strings.Count(rel, "/") == 1:
			if depth < helmMaxDepth && len(c.subcharts) < helmMaxSubcharts {
				if sub, err := loadHelmChart(bytes.NewReader(e.data), path.Join(c.root, rel), budget, depth+1); err == nil {
					c.subcharts = append(c.subcharts, sub)
				}
			}
		case strings.HasPrefix(rel, "charts/") && strings.Count(rel, "/") >= 2:
			dir := strings.SplitN(rel, "/", 3)[1]
			unpacked[dir] = append(unpacked[dir], helmFile{name: strings.SplitN(rel, "/", 3)[2], data: e.data})
		default:
			c.files = append(c.files, helmFile{name: rel, data: e.data})
		}
	}
	if c.chart.Name == "" {
		return nil, fmt.Errorf("Chart.yaml has no name")
	}
	dirs := make([]string, 0, len(unpacked))
	for d := range unpacked {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		sub := &helmChartFiles{root: path.Join(c.root, "charts", d)}
		for _, f := range unpacked[d] {
			if f.name == "Chart.yaml" {
				_ = yaml.Unmarshal(f.data, &sub.chart)
				continue
			}
			sub.files = append(sub.files, f)
		}
		if sub.chart.Name == "" {
			sub.chart.Name = d
		}
		if len(c.subcharts) < helmMaxSubcharts {
			c.subcharts = append(c.subcharts, sub)
		}
	}
	return c, nil
}

// helmScan collects findings across a chart and its subcharts.
type helmScan struct {
	vulns     []Vulnerability
	seen      map[string]bool // de-duplicates id+location
	images    map[string]bool
	subcharts []string
	lines     int // single lines of unreadable documents still allowed, see readHelmYAML
}

func (h *helmScan) add(chart, version, where string, v Vulnerability) {
	key := v.ID + "|" + where
	if h.seen[key] {
		return
	}
	h.seen[key] = true
	v.Package, v.Version = chart, version
	if where != "" {
		v.Description = fmt.Sprintf("%s (%s)", v.Description, where)
	}
	h.vulns = append(h.vulns, v)
}

func (h *helmScan) imageList() []string {
	out := make([]string, 0, len(h.images))
	for i := range h.images {
		out = append(out, i)
	}
	sort.Strings(out)
	return out
}

var deprecatedHelmAPIs = []struct {
	api, kinds, fix string
}{
	{"extensions/v1beta1", "", "use apps/v1 or networking.k8s.io/v1 (removed in Kubernetes 1.16/1.22)"},
	{"apps/v1beta1", "", "use apps/v1 (removed in Kubernetes 1.16)"},
	{"apps/v1beta2", "", "use apps/v1 (removed in Kubernetes 1.16)"},
	{"apiextensions.k8s.io/v1beta1", "", "use apiextensions.k8s.io/v1 (removed in Kubernetes 1.22)"},
	{"admissionregistration.k8s.io/v1beta1", "", "use admissionregistration.k8s.io/v1 (removed in Kubernetes 1.22)"},
	{"rbac.authorization.k8s.io/v1beta1", "", "use rbac.authorization.k8s.io/v1 (removed in Kubernetes 1.22)"},
	{"networking.k8s.io/v1beta1", "", "use networking.k8s.io/v1 (removed in Kubernetes 1.22)"},
	{"scheduling.k8s.io/v1beta1", "", "use scheduling.k8s.io/v1 (removed in Kubernetes 1.22)"},
	{"storage.k8s.io/v1beta1", "CSIDriver|CSINode|StorageClass|VolumeAttachment|CSIStorageCapacity", "use storage.k8s.io/v1 (removed in Kubernetes 1.22-1.27)"},
	{"batch/v1beta1", "", "use batch/v1 (removed in Kubernetes 1.25)"},
	{"policy/v1beta1", "", "PodSecurityPolicy is gone and PodDisruptionBudget moved to policy/v1 (removed in Kubernetes 1.25)"},
	{"autoscaling/v2beta1", "", "use autoscaling/v2 (removed in Kubernetes 1.25)"},
	{"autoscaling/v2beta2", "", "use autoscaling/v2 (removed in Kubernetes 1.26)"},
	{"flowcontrol.apiserver.k8s.io/v1beta1", "", "use flowcontrol.apiserver.k8s.io/v1 (removed in Kubernetes 1.26)"},
	{"flowcontrol.apiserver.k8s.io/v1beta2", "", "use flowcontrol.apiserver.k8s.io/v1 (removed in Kubernetes 1.29)"},
}

var (
	apiVersionLine   = regexp.MustCompile(`(?m)^\s*apiVersion:\s*["']?([A-Za-z0-9./-]+)["']?\s*$`)
	kindLine         = regexp.MustCompile(`(?m)^\s*kind:\s*["']?([A-Za-z]+)["']?\s*$`)
	imageLine        = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*["']?([^"'\s{}]+)["']?\s*$`)
	privilegedTrue   = regexp.MustCompile(`(?m)^\s*privileged:\s*true\b`)
	escalationTrue   = regexp.MustCompile(`(?m)^\s*allowPrivilegeEscalation:\s*true\b`)
	hostNSTrue       = regexp.MustCompile(`(?m)^\s*(hostNetwork|hostPID|hostIPC):\s*true\b`)
	hostPathKey      = regexp.MustCompile(`(?m)^\s*hostPath:\s*$`)
	runAsRoot        = regexp.MustCompile(`(?m)^\s*runAsUser:\s*0\s*$`)
	runAsNonRootNo   = regexp.MustCompile(`(?m)^\s*runAsNonRoot:\s*false\b`)
	dangerousCaps    = regexp.MustCompile(`(?m)^\s*-\s*["']?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|NET_RAW|ALL)["']?\s*$`)
	capsAddKey       = regexp.MustCompile(`(?m)^\s*add:\s*(\[[^\]]*\])?\s*$`)
	inlineDangerCaps = regexp.MustCompile(`add:\s*\[[^\]]*(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|ALL)`)
	wildcardRule     = regexp.MustCompile(`(?m)^\s*(verbs|resources|apiGroups):\s*\[\s*["']\*["']\s*\]`)
	wildcardItem     = regexp.MustCompile(`(?m)^\s*(verbs|resources):\s*\n\s*-\s*["']\*["']`)
	clusterAdminRef  = regexp.MustCompile(`(?m)^\s*name:\s*["']?cluster-admin["']?\s*$`)
	secretsAccess    = regexp.MustCompile(`(?m)resources:[^\n]*\bsecrets\b|resources:\s*\n(\s*-\s*[^\n]*\n)*?\s*-\s*["']?secrets["']?`)
	limitsKey        = regexp.MustCompile(`(?m)^\s*limits:\s*`)
	automountTrue    = regexp.MustCompile(`(?m)^\s*automountServiceAccountToken:\s*true\b`)
	podSpecKinds     = map[string]bool{"Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true, "Pod": true, "ReplicaSet": true}
)

func (h *helmScan) scanChart(c *helmChartFiles, chart, version string) {
	name, ver := c.chart.Name, c.chart.Version
	if name == "" {
		name, ver = chart, version
	}
	if c.root != "" && chart != name {
		h.subcharts = append(h.subcharts, name+"@"+ver)
	}
	if c.chart.Deprecated {
		h.add(name, ver, "Chart.yaml", Vulnerability{ID: "HELM-DEPRECATED-001", Severity: "MEDIUM", Title: "Chart is deprecated",
			Description: fmt.Sprintf("Helm chart '%s' version '%s' is marked as deprecated and no longer maintained", name, ver)})
	}
	if c.chart.APIVersion == "v1" {
		h.add(name, ver, "Chart.yaml", Vulnerability{ID: "HELM-APIVERSION-001", Severity: "LOW", Title: "Helm 2 chart format",
			Description: "The chart uses apiVersion v1 (Helm 2), which is no longer maintained; repackage it as apiVersion v2"})
	}
	for _, d := range c.chart.Dependencies {
		repo := strings.TrimSpace(d.Repository)
		if strings.HasPrefix(repo, "http://") {
			h.add(name, ver, "Chart.yaml", Vulnerability{ID: "HELM-DEP-001", Severity: "HIGH", Title: "Dependency fetched over plain HTTP",
				Description: fmt.Sprintf("Dependency %s is pulled from %s without TLS; it can be replaced in transit", d.Name, repo)})
		}
		if v := strings.TrimSpace(d.Version); v == "" || v == "*" || strings.ContainsAny(v, "x*") && !strings.ContainsAny(v, "0123456789") {
			h.add(name, ver, "Chart.yaml", Vulnerability{ID: "HELM-DEP-002", Severity: "MEDIUM", Title: "Unpinned dependency version",
				Description: fmt.Sprintf("Dependency %s has version constraint %q; builds can silently pick up different chart content", d.Name, d.Version)})
		}
	}

	for _, f := range c.files {
		switch {
		case f.name == "values.yaml" || strings.HasPrefix(f.name, "values") && strings.HasSuffix(f.name, ".yaml"):
			h.scanValues(name, ver, f)
		case strings.HasPrefix(f.name, "templates/") && (strings.HasSuffix(f.name, ".yaml") || strings.HasSuffix(f.name, ".yml") || strings.HasSuffix(f.name, ".tpl")):
			for i, doc := range splitYAMLDocs(f.data) {
				where := f.name
				if i > 0 {
					where = fmt.Sprintf("%s#%d", f.name, i+1)
				}
				h.scanManifest(name, ver, where, doc)
			}
		}
	}
	for _, sub := range c.subcharts {
		h.scanChart(sub, name, ver)
	}
}

var yamlDocSeparator = regexp.MustCompile(`(?m)^---[ \t\r]*(#.*)?$`)

// splitYAMLDocs splits a manifest file on document separators.
func splitYAMLDocs(data []byte) [][]byte {
	var docs [][]byte
	for _, d := range yamlDocSeparator.Split(string(data), -1) {
		if strings.TrimSpace(d) != "" {
			docs = append(docs, []byte(d))
		}
	}
	return docs
}

func (h *helmScan) scanManifest(chart, ver, where string, doc []byte) {
	content := string(doc)
	facts := readHelmYAML(content, &h.lines)
	kind := facts.kind
	if m := kindLine.FindStringSubmatch(content); kind == "" && m != nil {
		kind = m[1]
	}
	apis := []string{facts.apiVersion}
	for _, m := range apiVersionLine.FindAllStringSubmatch(content, -1) {
		apis = append(apis, m[1])
	}
	for _, api := range apis {
		for _, d := range deprecatedHelmAPIs {
			if api != d.api {
				continue
			}
			if d.kinds != "" && !regexp.MustCompile(`^(`+d.kinds+`)$`).MatchString(kind) {
				continue
			}
			h.add(chart, ver, where, Vulnerability{ID: "HELM-API-" + strings.ReplaceAll(d.api, "/", "-"), Severity: "HIGH", Title: "Removed Kubernetes API",
				Description: fmt.Sprintf("%s uses API %s, which current clusters reject: %s", orKind(kind), d.api, d.fix)})
		}
	}
	h.scanImages(chart, ver, where, content, facts)
	h.scanPodSecurity(chart, ver, where, kind, content, facts)

	switch kind {
	case "ClusterRole", "Role":
		if facts.wildcardRBAC || wildcardRule.MatchString(content) || wildcardItem.MatchString(content) {
			h.add(chart, ver, where, Vulnerability{ID: "HELM-RBAC-001", Severity: "HIGH", Title: "Wildcard RBAC permissions",
				Description: fmt.Sprintf("%s grants '*' verbs, resources or API groups; grant the specific permissions the workload needs", kind)})
		}
		if facts.secretsAccess || secretsAccess.MatchString(content) {
			sev := "MEDIUM"
			if kind == "ClusterRole" {
				sev = "HIGH"
			}
			h.add(chart, ver, where, Vulnerability{ID: "HELM-RBAC-003", Severity: sev, Title: "Role can read Secrets",
				Description: fmt.Sprintf("%s grants access to Secrets; a compromised pod using it can read every credential in scope", kind)})
		}
	case "ClusterRoleBinding", "RoleBinding":
		if facts.clusterAdmin || clusterAdminRef.MatchString(content) {
			h.add(chart, ver, where, Vulnerability{ID: "HELM-RBAC-002", Severity: "CRITICAL", Title: "Binding to cluster-admin",
				Description: fmt.Sprintf("%s binds a subject to cluster-admin, giving it full control of the cluster", kind)})
		}
	}
}

func orKind(kind string) string {
	if kind == "" {
		return "The manifest"
	}
	return kind
}

func (h *helmScan) scanPodSecurity(chart, ver, where, kind, content string, facts *helmFacts) {
	if facts.privileged || privilegedTrue.MatchString(content) {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-001", Severity: "HIGH", Title: "Privileged container",
			Description: "A container runs privileged, with full access to the host's devices and kernel"})
	}
	if facts.hostPath || hostPathKey.MatchString(content) {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-002", Severity: "MEDIUM", Title: "hostPath volume usage",
			Description: "A pod mounts a hostPath volume, exposing the node's filesystem to the container"})
	}
	if podSpecKinds[kind] && !facts.limits && !limitsKey.MatchString(content) && !strings.Contains(content, ".Values.resources") && !strings.Contains(content, "toYaml .Values") {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-003", Severity: "LOW", Title: "Missing resource limits",
			Description: fmt.Sprintf("%s sets no resource limits; one pod can starve the node", kind)})
	}
	ns := facts.hostNamespace
	if m := hostNSTrue.FindStringSubmatch(content); ns == "" && m != nil {
		ns = m[1]
	}
	if ns != "" {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-004", Severity: "HIGH", Title: "Host namespace shared",
			Description: fmt.Sprintf("The pod sets %s: true and shares the node's %s namespace", ns, strings.TrimPrefix(ns, "host"))})
	}
	if facts.escalation || escalationTrue.MatchString(content) {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-005", Severity: "MEDIUM", Title: "Privilege escalation allowed",
			Description: "A container sets allowPrivilegeEscalation: true; processes can gain more privileges than their parent"})
	}
	if facts.rootUser || runAsRoot.MatchString(content) || runAsNonRootNo.MatchString(content) {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-006", Severity: "MEDIUM", Title: "Container runs as root",
			Description: "The security context runs the container as UID 0 or disables runAsNonRoot"})
	}
	// Only the YAML itself tells an added capability from a dropped one
	if facts.dangerousCaps || !facts.complete && (inlineDangerCaps.MatchString(content) || capsAddKey.MatchString(content) && dangerousCaps.MatchString(content)) {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-007", Severity: "HIGH", Title: "Dangerous Linux capability added",
			Description: "A container adds a capability such as SYS_ADMIN, NET_ADMIN, SYS_PTRACE or ALL, which allow container escape or host network control"})
	}
	if (facts.automount || automountTrue.MatchString(content)) && podSpecKinds[kind] {
		h.add(chart, ver, where, Vulnerability{ID: "HELM-SEC-008", Severity: "LOW", Title: "Service account token mounted",
			Description: "The pod explicitly mounts its service account token; set automountServiceAccountToken: false unless it calls the Kubernetes API"})
	}
}

func (h *helmScan) scanImages(chart, ver, where, content string, facts *helmFacts) {
	images := facts.images
	for _, m := range imageLine.FindAllStringSubmatch(content, -1) {
		images = append(images, m[1])
	}
	for _, img := range images {
		if strings.Contains(img, "{{") {
			continue
		}
		if h.images == nil {
			h.images = map[string]bool{}
		}
		h.images[img] = true
		if strings.Contains(img, "@sha256:") {
			continue
		}
		last := img[strings.LastIndex(img, "/")+1:]
		if !strings.Contains(last, ":") || strings.HasSuffix(last, ":latest") {
			h.add(chart, ver, where, Vulnerability{ID: "HELM-IMG-001", Severity: "MEDIUM", Title: "Mutable image tag",
				Description: fmt.Sprintf("Image %s has no tag or uses :latest; the deployed content can change without a chart change. Pin a version or digest", img)})
		}
	}
}

// helmValues is the subset of values.yaml checked directly (templates often take these
// settings from values, so they never appear literally in a template).
var (
	valuesPrivileged = regexp.MustCompile(`(?m)^\s*privileged:\s*true\b`)
	valuesHostNet    = regexp.MustCompile(`(?m)^\s*hostNetwork:\s*true\b`)
	valuesTagLatest  = regexp.MustCompile(`(?m)^\s*tag:\s*["']?latest["']?\s*$`)
	valuesRunAsRoot  = regexp.MustCompile(`(?m)^\s*runAsUser:\s*0\s*$`)
	valuesSecretKey  = regexp.MustCompile(`(?mi)^\s*(password|passwd|secret|token|apiKey|api_key|accessKey|secretKey|privateKey):\s*["']?([^"'\s#]{8,})["']?\s*$`)
)

func (h *helmScan) scanValues(chart, ver string, f helmFile) {
	c := string(f.data)
	facts := readHelmYAML(c, &h.lines)
	if facts.privileged || valuesPrivileged.MatchString(c) {
		h.add(chart, ver, f.name, Vulnerability{ID: "HELM-SEC-001", Severity: "HIGH", Title: "Privileged container",
			Description: "values.yaml enables a privileged container by default"})
	}
	ns := facts.hostNamespace
	if ns == "" && valuesHostNet.MatchString(c) {
		ns = "hostNetwork"
	}
	if ns != "" {
		h.add(chart, ver, f.name, Vulnerability{ID: "HELM-SEC-004", Severity: "HIGH", Title: "Host namespace shared",
			Description: fmt.Sprintf("values.yaml enables %s by default", ns)})
	}
	if facts.rootUser || valuesRunAsRoot.MatchString(c) {
		h.add(chart, ver, f.name, Vulnerability{ID: "HELM-SEC-006", Severity: "MEDIUM", Title: "Container runs as root",
			Description: "values.yaml sets runAsUser: 0 by default"})
	}
	if facts.tagLatest || valuesTagLatest.MatchString(c) {
		h.add(chart, ver, f.name, Vulnerability{ID: "HELM-IMG-001", Severity: "MEDIUM", Title: "Mutable image tag",
			Description: "values.yaml defaults an image tag to latest"})
	}
	credentials := facts.credentials
	for _, m := range valuesSecretKey.FindAllStringSubmatch(c, -1) {
		credentials = append(credentials, [2]string{m[1], m[2]})
	}
	for _, m := range credentials {
		v := m[1]
		if strings.HasPrefix(v, "{{") || strings.Contains(v, helmPlaceholder) || strings.EqualFold(v, "changeme") || strings.HasPrefix(v, "<") || strings.EqualFold(v, "required") {
			continue
		}
		h.add(chart, ver, f.name, Vulnerability{ID: "HELM-SECRET-001", Severity: "HIGH", Title: "Default credential in values",
			Description: fmt.Sprintf("values.yaml ships a default value for %s; every install that keeps the default shares the credential", m[0])})
		break
	}
}
