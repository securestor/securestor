package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const sampleDockerfile = "# syntax=docker/dockerfile:1\n\nARG V=latest\nFROM alpine:latest\nADD . /app\nRUN apk add curl\n"

func TestIsDockerfile(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		want    bool
	}{
		"comment, ARG, FROM": {sampleDockerfile, true},
		"lower case, CRLF":   {"# x\r\nfrom alpine:3.20\r\n", true},
		"BOM":                {"\ufeffFROM alpine\n", true},
		"continued ARG":      {"ARG A=1 \\\n  B=2\nFROM alpine\n", true},
		"JSON manifest":      {`{"schemaVersion":2}`, false},
		"only comments":      {"# notes\n", false},
		"YAML":               {"# compose\nservices:\n  a:\n", false},
		"shell script":       {"#!/bin/sh\necho hi\n", false},
		"FROM later on":      {"hello\nFROM alpine\n", false},
		"empty":              {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := isDockerfile(writeArtifactTemp(t, []byte(tc.content))); got != tc.want {
				t.Errorf("isDockerfile = %v, want %v", got, tc.want)
			}
		})
	}
}

// fakeTrivy answers only when, like the real tool, it is given a file named Dockerfile.
func fakeTrivy(t *testing.T, output string) *DockerManifestScanner {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trivy")
	script := "#!/bin/sh\nfor a; do :; done\n[ \"$(basename \"$a\")\" = Dockerfile ] || exit 3\ncat <<'JSON'\n" + output + "\nJSON\n"
	if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	s := NewDockerManifestScanner()
	s.trivyPath = p
	return s
}

func TestDockerManifestScannerChecksDockerfile(t *testing.T) {
	s := fakeTrivy(t, `{"Results":[{"Type":"dockerfile","Misconfigurations":[
		{"ID":"DS-0001","Title":"latest","Message":"Specify a tag","Resolution":"Add a tag","Severity":"MEDIUM","Status":"FAIL","CauseMetadata":{"StartLine":4}},
		{"ID":"DS-0002","Title":"root","Severity":"HIGH","Status":"FAIL"},
		{"ID":"DS-0003","Severity":"HIGH","Status":"PASS"}]}]}`)
	res, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(sampleDockerfile)), "docker")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Total != 2 || res.Summary.High != 1 || res.Summary.Medium != 1 {
		t.Errorf("summary = %+v", res.Summary)
	}
	v := findingIDs(res.Vulnerabilities)["DS-0001"]
	if v.Version != "line 4" || !strings.Contains(v.Description, "Fix: Add a tag") {
		t.Errorf("finding = %+v", v)
	}
}

func TestDockerManifestScannerCleanDockerfile(t *testing.T) {
	s := fakeTrivy(t, `{"Results":[{"Type":"dockerfile","MisconfSummary":{"Successes":27,"Failures":0}}]}`)
	res, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(sampleDockerfile)), "docker")
	if err != nil || len(res.Vulnerabilities) != 0 {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
}

func TestDockerManifestScannerUncheckedDockerfileIsAnError(t *testing.T) {
	s := fakeTrivy(t, `{"SchemaVersion":2}`)
	if _, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(sampleDockerfile)), "docker"); err == nil {
		t.Fatal("a Dockerfile trivy did not check must not be reported clean")
	}
}

func TestDockerManifestScannerStillRejectsMalformedManifest(t *testing.T) {
	_, err := NewDockerManifestScanner().Scan(context.Background(), writeArtifactTemp(t, []byte("not a manifest")), "docker")
	if err == nil || !strings.Contains(err.Error(), "failed to parse Docker manifest") {
		t.Fatalf("err = %v", err)
	}
}

func TestDockerManifestScannerRealTrivy(t *testing.T) {
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Skip("trivy is not installed")
	}
	s := NewDockerManifestScanner()
	res, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(sampleDockerfile)), "docker")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Vulnerabilities) == 0 {
		t.Error("expected findings for an untagged base image running as root")
	}
	clean := "FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n"
	res, err = s.Scan(context.Background(), writeArtifactTemp(t, []byte(clean)), "docker")
	if err != nil || len(res.Vulnerabilities) != 0 {
		t.Errorf("clean Dockerfile: res = %+v, err = %v", res, err)
	}
}
