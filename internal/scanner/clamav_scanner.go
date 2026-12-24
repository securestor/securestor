package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// MalwareDetection is one file ClamAV flagged.
type MalwareDetection struct {
	File      string `json:"file"`
	Signature string `json:"signature"`
}

// MalwareReport is the outcome of a ClamAV run over one artifact.
type MalwareReport struct {
	Engine           string             // clamscan or clamdscan
	EngineVersion    string             // e.g. 1.4.1
	SignatureVersion string             // database version, e.g. 27490
	SignatureDate    string             // database build date as ClamAV prints it
	ScannedFiles     int                // files ClamAV looked at, archive members included
	InfectedFiles    int                // files with a detection
	Detections       []MalwareDetection // one per detection
}

// MalwareEngine scans artifacts for malware with ClamAV: through this server's
// clamd (see StartClamd) if it is ready, otherwise with clamscan.
// CLAMAV_DATABASE_PATH points both at a non-default database.
type MalwareEngine struct {
	bin   string
	dbDir string
}

// NewMalwareEngineFromEnv returns the configured ClamAV engine.
func NewMalwareEngineFromEnv() *MalwareEngine {
	return &MalwareEngine{bin: "clamscan", dbDir: strings.TrimSpace(os.Getenv("CLAMAV_DATABASE_PATH"))}
}

// Name returns the engine binary in use.
func (e *MalwareEngine) Name() string {
	if remote != nil {
		return "clamscan"
	}
	return e.bin
}

// Available reports whether the ClamAV binary is installed.
func (e *MalwareEngine) Available() bool {
	if remote != nil {
		// Not known yet: a scan waits for a worker rather than being left out.
		status := remote.Status()
		return status == nil || status.Malware
	}
	_, err := exec.LookPath(e.bin)
	return err == nil
}

// Scan runs ClamAV over path (archives are unpacked by ClamAV itself).
// An error means the scan did not complete; it never means "clean".
func (e *MalwareEngine) Scan(ctx context.Context, path string) (*MalwareReport, error) {
	if remote != nil {
		res, err := remoteResult(remote.Run(ctx, &Job{Kind: JobMalware, Needs: []string{CapMalware}}, path))
		if err != nil {
			return nil, err
		}
		if res.Malware == nil {
			return nil, errors.New("the scan worker sent no malware result")
		}
		return res.Malware, nil
	}
	if clamdDoor != nil {
		report, err := scanThroughDoor(ctx, clamdDoor, path)
		if err == nil || ctx.Err() != nil {
			return report, err
		}
		slog.WarnContext(ctx, "clamd could not scan an artifact; scanning it with clamscan", "component", "clamd", "error", err)
	}
	if d := clamd.Load(); d != nil && !d.private && d.ready(ctx) {
		config := "--config-file=" + d.conf
		report, err := runClam(ctx, "clamdscan", []string{config, "--infected", "--fdpass", "--multiscan"}, []string{config}, path)
		if err == nil {
			report.ScannedFiles = max(countFiles(path), report.ScannedFiles)
			return report, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		slog.WarnContext(ctx, "clamd could not scan an artifact; scanning it with clamscan", "component", "clamd", "error", err)
	}
	args := []string{"--infected", "--recursive", "--scan-archive=yes", "--alert-exceeds-max=no"}
	var database []string
	if e.dbDir != "" {
		database = []string{"--database=" + e.dbDir}
	}
	return runClam(ctx, e.bin, append(args, database...), database, path)
}

// runClam scans path with clamscan or clamdscan. versionArgs make the program
// report the database it scans with.
func runClam(ctx context.Context, bin string, args, versionArgs []string, path string) (*MalwareReport, error) {
	cmd := toolenv.Command(ctx, bin, append(args, "--", path)...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	// Exit codes: 0 clean, 1 detections, 2 error.
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("%s failed: %s", bin, clamErrorText(out.String(), err))
		}
	}
	report := ParseClamOutput(out.String(), path)
	report.Engine = bin
	report.EngineVersion, report.SignatureVersion, report.SignatureDate = clamVersion(ctx, bin, versionArgs)
	if err == nil && len(report.Detections) > 0 {
		// Exit 0 with FOUND lines cannot happen; trust the exit code.
		report.Detections, report.InfectedFiles = nil, 0
	}
	if err != nil && len(report.Detections) == 0 {
		return nil, fmt.Errorf("%s reported detections but printed none it could parse", bin)
	}
	return report, nil
}

// ParseClamOutput reads clamscan/clamdscan output: "<file>: <signature> FOUND"
// lines and the SCAN SUMMARY counters. Paths under root are made relative.
func ParseClamOutput(output, root string) *MalwareReport {
	r := &MalwareReport{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasSuffix(line, " FOUND"):
			i := strings.LastIndex(line, ": ")
			if i < 0 {
				continue
			}
			file := line[:i]
			if rel, err := filepath.Rel(root, file); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
				file = rel
			} else {
				file = filepath.Base(file)
			}
			r.Detections = append(r.Detections, MalwareDetection{
				File:      file,
				Signature: strings.TrimSuffix(line[i+2:], " FOUND"),
			})
		case strings.HasPrefix(line, "Scanned files:"):
			r.ScannedFiles = atoiField(line)
		case strings.HasPrefix(line, "Infected files:"):
			r.InfectedFiles = atoiField(line)
		}
	}
	if r.InfectedFiles == 0 {
		r.InfectedFiles = len(r.Detections)
	}
	if r.ScannedFiles < r.InfectedFiles {
		r.ScannedFiles = r.InfectedFiles
	}
	return r
}

// ParseClamVersion reads "ClamAV 1.4.1/27490/Sun Dec 15 09:28:12 2024".
func ParseClamVersion(s string) (engine, sigVersion, sigDate string) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "ClamAV "))
	parts := strings.SplitN(s, "/", 3)
	engine = parts[0]
	if len(parts) > 1 {
		sigVersion = parts[1]
	}
	if len(parts) > 2 {
		sigDate = parts[2]
	}
	return
}

// Version returns the engine version and the signature database version and
// date; the database fields are empty when no signatures are installed.
func (e *MalwareEngine) Version(ctx context.Context) (engine, sigVersion, sigDate string) {
	if remote != nil {
		if status := remote.Status(); status != nil {
			return status.ClamVersion, status.ClamSignature, status.ClamDate
		}
		return "", "", ""
	}
	var database []string
	if e.dbDir != "" {
		database = []string{"--database=" + e.dbDir}
	}
	return clamVersion(ctx, e.bin, database)
}

func clamVersion(ctx context.Context, bin string, args []string) (string, string, string) {
	vctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := toolenv.Command(vctx, bin, append([]string{"--version"}, args...)...).Output()
	if err != nil {
		return "", "", ""
	}
	return ParseClamVersion(string(out))
}

func atoiField(line string) int {
	f := strings.Fields(line)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[len(f)-1])
	return n
}

// clamErrorText keeps the useful part of ClamAV's error output.
func clamErrorText(out string, err error) string {
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "ERROR:") || strings.Contains(l, "No supported database files found") {
			if strings.Contains(l, "database") {
				return "no virus signature database is installed (run freshclam, or set CLAMAV_DATABASE_PATH)"
			}
			return strings.TrimSpace(strings.TrimPrefix(l, "ERROR:"))
		}
	}
	return err.Error()
}
