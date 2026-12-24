package scanner

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// isDockerfile reports whether the file reads as a Dockerfile: after comments and blank
// lines, its first instruction is FROM, optionally preceded by ARG. The scan pipeline drops
// the uploaded file's name, so only the content can tell.
func isDockerfile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	continued := false // inside an ARG that ends its lines with a backslash
	for first := true; sc.Scan(); first = false {
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !continued {
			fields := strings.Fields(line)
			switch strings.ToUpper(fields[0]) {
			case "FROM":
				return len(fields) > 1
			case "ARG":
			default:
				return false
			}
		}
		continued = strings.HasSuffix(line, "\\")
	}
	return false
}

// scanDockerfile runs Trivy's Dockerfile checks. The other docker engines look for packages
// and secrets, so nothing else reports insecure Dockerfile instructions.
func (s *DockerManifestScanner) scanDockerfile(ctx context.Context, artifactPath, artifactType string) (*ScanResult, error) {
	startTime := time.Now()

	data, err := os.ReadFile(artifactPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read Dockerfile: %w", err)
	}
	// Trivy recognises a Dockerfile by its name, which the pipeline's temp file lacks.
	dir, err := os.MkdirTemp("", "dockerfile-scan-")
	if err != nil {
		return nil, fmt.Errorf("failed to stage Dockerfile: %w", err)
	}
	defer os.RemoveAll(dir)
	staged := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(staged, data, 0o600); err != nil {
		return nil, fmt.Errorf("failed to stage Dockerfile: %w", err)
	}

	cmd := toolenv.Command(ctx, s.trivyPath, "config", "--format", "json", "--quiet", staged)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("trivy timed out checking the Dockerfile: %w", ctx.Err())
		}
		return nil, fmt.Errorf("trivy config failed: %w, stderr: %s", err, stderr.String())
	}

	vulns, err := parseDockerfileChecks(stdout.Bytes())
	if err != nil {
		return nil, err
	}
	return &ScanResult{
		ScannerName:     s.Name(),
		ScannerVersion:  "1.0.0",
		ArtifactType:    artifactType,
		Vulnerabilities: vulns,
		Summary:         calculateSummary(vulns),
		ScanDuration:    time.Since(startTime).Seconds(),
		Metadata: map[string]interface{}{
			"content":         "dockerfile",
			"scan_tools_used": []string{"trivy"},
		},
	}, nil
}

// parseDockerfileChecks converts "trivy config" output for a single Dockerfile. Trivy exits 0
// with no dockerfile result when it cannot parse the file, which must not pass as clean.
func parseDockerfileChecks(output []byte) ([]Vulnerability, error) {
	var report struct {
		Results []struct {
			Type              string
			Misconfigurations []struct {
				ID, Title, Description, Message, Resolution, Severity, Status string
				References                                                    []string
				CauseMetadata                                                 struct{ StartLine int }
			}
		}
	}
	if err := decodeFirstJSONObject(output, &report); err != nil {
		return nil, fmt.Errorf("failed to parse trivy config output: %w", err)
	}

	checked := false
	vulns := []Vulnerability{}
	for _, r := range report.Results {
		if r.Type != "dockerfile" {
			continue
		}
		checked = true
		for _, m := range r.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			v := Vulnerability{
				ID:         m.ID,
				Severity:   normalizeSeverity(m.Severity),
				Title:      m.Title,
				Package:    "Dockerfile",
				References: m.References,
			}
			if m.CauseMetadata.StartLine > 0 {
				v.Version = fmt.Sprintf("line %d", m.CauseMetadata.StartLine)
			}
			var parts []string
			for _, p := range []string{m.Message, m.Description} {
				if p != "" {
					parts = append(parts, p)
				}
			}
			if m.Resolution != "" {
				parts = append(parts, "Fix: "+m.Resolution)
			}
			v.Description = strings.Join(parts, "\n")
			vulns = append(vulns, v)
		}
	}
	if !checked {
		return nil, errors.New("trivy could not parse the Dockerfile, so it was not checked")
	}
	return vulns, nil
}
