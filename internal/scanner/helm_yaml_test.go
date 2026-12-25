package scanner

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func helmIDs(t *testing.T, file, body string) string {
	t.Helper()
	files := map[string][]byte{"c/Chart.yaml": []byte("apiVersion: v2\nname: c\nversion: 1.0.0\n"), "c/" + file: []byte(body)}
	res, err := scanChart(t, files)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, v := range res.Vulnerabilities {
		ids[strings.TrimPrefix(v.ID, "HELM-")] = true
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// The same setting must be found however the YAML is written.
func TestHelmScannerReadsEveryYAMLStyle(t *testing.T) {
	pod := func(container string) string {
		return "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: nginx:1.27\n      resources: {limits: {cpu: 1}}\n" + container
	}
	for name, c := range map[string]struct{ file, body, want string }{
		"privileged, one line":        {"templates/a.yaml", pod("      securityContext: {privileged: true}\n"), "SEC-001"},
		"privileged, several lines":   {"templates/a.yaml", pod("      securityContext:\n        privileged: true\n"), "SEC-001"},
		"privileged, quoted key":      {"templates/a.yaml", pod("      securityContext:\n        \"privileged\": true\n"), "SEC-001"},
		"privileged, YAML 1.1":        {"templates/a.yaml", pod("      securityContext:\n        privileged: yes\n"), "SEC-001"},
		"privileged, flow over lines": {"templates/a.yaml", pod("      securityContext: {\n        runAsNonRoot: true, privileged:\n          true}\n"), "SEC-001"},
		"not privileged":              {"templates/a.yaml", pod("      securityContext: {privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true}\n"), ""},
		"value from a template":       {"templates/a.yaml", pod("      securityContext: {privileged: {{ .Values.p }}}\n"), ""},
		"whole object as JSON": {"templates/a.yaml", `{"apiVersion":"v1","kind":"Pod","spec":{"hostPID":true,"containers":[{"name":"a","image":"nginx:latest"}]}}`,
			"IMG-001 SEC-003 SEC-004"},
		"escalation and root":     {"templates/a.yaml", pod("      securityContext: {allowPrivilegeEscalation: true, runAsUser: 0}\n"), "SEC-005 SEC-006"},
		"root with a comment":     {"templates/a.yaml", pod("      securityContext:\n        runAsUser: 0 # root\n"), "SEC-006"},
		"hostPath, one line":      {"templates/a.yaml", pod("  volumes: [{name: h, hostPath: {path: /}}]\n"), "SEC-002"},
		"hostPath, first in item": {"templates/a.yaml", pod("  volumes:\n    - hostPath:\n        path: /\n      name: h\n"), "SEC-002"},
		"capability added":        {"templates/a.yaml", pod("      securityContext: {capabilities: {add: [CAP_SYS_ADMIN]}}\n"), "SEC-007"},
		"all capabilities dropped, a harmless one added": {"templates/a.yaml",
			pod("      securityContext:\n        capabilities:\n          drop:\n            - ALL\n          add:\n            - NET_BIND_SERVICE\n"), ""},
		"token mounted":     {"templates/a.yaml", pod("  \"automountServiceAccountToken\": true\n"), "SEC-008"},
		"image, one line":   {"templates/a.yaml", "kind: Pod\nspec: {containers: [{image: nginx, resources: {limits: {cpu: 1}}}]}\n", "IMG-001"},
		"wildcard role":     {"templates/a.yaml", "kind: Role\nrules: [{apiGroups: [''], resources: [pods], verbs: ['*']}]\n", "RBAC-001"},
		"role with secrets": {"templates/a.yaml", "kind: Role\nrules:\n  - {apiGroups: [''], verbs: [get], resources: [\n      pods, secrets]}\n", "RBAC-003"},
		"cluster-admin":     {"templates/a.yaml", "kind: ClusterRoleBinding\nroleRef: {kind: ClusterRole, name: cluster-admin}\n", "RBAC-002"},
		"removed API":       {"templates/a.yaml", "{apiVersion: policy/v1beta1, kind: PodDisruptionBudget}\n", "API-policy-v1beta1"},
		"template conditions around it": {"templates/a.yaml",
			"{{- if .Values.on }}\n" + pod("      {{- with .Values.x }}\n      securityContext: {privileged: true}\n      {{- end }}\n      env:\n        {{- toYaml .Values.env | nindent 8 }}\n") + "{{- end }}\n", "SEC-001"},
		"not valid YAML before rendering": {"templates/a.yaml",
			pod("      args: [a\n      securityContext: {privileged: true}\n"), "SEC-001"},
		"second document, separator with comment": {"templates/a.yaml",
			"kind: ConfigMap\n--- # next\n" + pod("      securityContext: {privileged: true}\n"), "SEC-001"},
		"values":            {"values.yaml", "pod: {privileged: true, hostNetwork: true, runAsUser: 0}\nimage: {repository: x, tag: latest}\nauth: {password: Sup3rSecret}\n", "IMG-001 SEC-001 SEC-004 SEC-006 SECRET-001"},
		"harmless values":   {"values.yaml", "pod: {privileged: false}\nimage: {tag: '1.2'}\nauth: {password: changeme, token: ''}\n", ""},
		"windows line ends": {"templates/a.yaml", strings.ReplaceAll("{{- if .Values.on }}\n"+pod("      securityContext: {privileged: true}\n")+"{{- end }}\n", "\n", "\r\n"), "SEC-001"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := helmIDs(t, c.file, c.body); got != c.want {
				t.Errorf("found %q, want %q", got, c.want)
			}
		})
	}
}

// Hostile YAML must neither hang nor crash the scan.
func TestHelmYAMLStaysBounded(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c <= 'k'; c++ {
		p := string(c - 1)
		bomb += string(c) + ": &" + string(c) + " [" + strings.TrimSuffix(strings.Repeat("*"+p+",", 9), ",") + "]\n"
	}
	for name, body := range map[string]string{
		"alias bomb":       bomb,
		"self reference":   "a: &a {b: *a}\n",
		"deep nesting":     strings.Repeat("{a: ", 200_000),
		"deep lists":       strings.Repeat("[", 200_000),
		"many broken rows": "a: [\n" + strings.Repeat("b: {c: 1}\n", 400_000),
		"open action":      strings.Repeat("{{ ", 300_000),
	} {
		t.Run(name, func(t *testing.T) {
			start, budget := time.Now(), helmLineBudget
			readHelmYAML(body, &budget)
			limit := 10 * time.Second
			if raceDetector { // about ten times slower
				limit = time.Minute
			}
			if d := time.Since(start); d > limit {
				t.Errorf("took %s", d)
			} else {
				t.Logf("%s", d.Round(time.Millisecond))
			}
		})
	}
}
