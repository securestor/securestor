package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// ErrMatchUnavailable means that SBOMs cannot be matched now, whichever it is.
var ErrMatchUnavailable = errors.New("SBOMs cannot be matched against vulnerability data")

// ErrMatchNotAllowed means that no connected worker may have this SBOM, because
// of the storage zone of its artifact. Others can still be matched.
var ErrMatchNotAllowed = errors.New("the SBOM may not leave the storage zone of its artifact, and no scan worker inside the zone that can match it is connected (SCAN_WORKER_ZONE_TOKEN)")

// DeclaredSBOMKey is where a scanner's result, and then the scan's metadata, hold
// an SBOM of what the package's own manifest declares (package_manifest.go).
// Syft lists nothing in such packages, so the artifact's SBOM does not have it.
const DeclaredSBOMKey = "declared_sbom"

const maxDeclaredSBOM = 1 << 20 // a larger one is left to the full scans

func declareSBOM(res *ScanResult, document []byte) {
	if len(document) == 0 || len(document) > maxDeclaredSBOM {
		return
	}
	if res.Metadata == nil {
		res.Metadata = map[string]interface{}{}
	}
	res.Metadata[DeclaredSBOMKey] = string(document)
}

// DeclaredSBOM returns the declared SBOM in the results of a scan, or "".
func DeclaredSBOM(results []*ScanResult) string {
	for _, r := range results {
		if r == nil {
			continue
		}
		if doc, ok := r.Metadata[DeclaredSBOMKey].(string); ok && doc != "" {
			return doc
		}
	}
	return ""
}

// MatchesWithGrype reports whether the scanner finds vulnerabilities with Grype.
func MatchesWithGrype(scannerName string) bool {
	switch scannerName {
	case syftGrypeScannerName, firmwareSBOMScannerName, nugetScannerName:
		return true
	}
	return false
}

// SBOMDataBuilt returns when the vulnerability data that MatchSBOM uses was
// built, and false while SBOMs cannot be matched.
func SBOMDataBuilt() (time.Time, bool) {
	if remote != nil {
		if status := remote.Status(); status == nil || !status.MatchSBOM {
			return time.Time{}, false
		}
	} else if !grypeInstalled() {
		return time.Time{}, false
	}
	return GrypeDBBuilt()
}

// MatchSBOM matches a stored SBOM against the current vulnerability data, here
// or in a scan worker. It needs nothing but the document.
func MatchSBOM(ctx context.Context, document []byte) ([]Vulnerability, error) {
	if remote != nil {
		if status := remote.Status(); status == nil || !status.MatchSBOM {
			return nil, fmt.Errorf("%w: no scan worker that can do it is connected", ErrMatchUnavailable)
		}
		// Do not wait for a worker: SBOMs are checked one after the other
		if l := LimitsOf(ctx); l != (Limits{}) && !remote.Can(l, CapMatchSBOM) {
			return nil, ErrMatchNotAllowed
		}
	} else if !grypeInstalled() {
		return nil, fmt.Errorf("%w: grype is not installed", ErrMatchUnavailable)
	}

	f, err := os.CreateTemp("", "sbom-match-*.json")
	if err != nil {
		return nil, fmt.Errorf("stage the SBOM: %w", err)
	}
	defer os.Remove(f.Name())
	_, err = f.Write(document)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("stage the SBOM: %w", err)
	}

	if remote == nil {
		return matchSBOMFile(ctx, f.Name())
	}
	res, err := remoteResult(sendJob(ctx, &Job{Kind: JobMatchSBOM, Needs: []string{CapMatchSBOM}}, f.Name()))
	if err != nil {
		return nil, err
	}
	if len(res.Results) != 1 || res.Results[0] == nil {
		return nil, errors.New("the scan worker sent an incomplete result")
	}
	return res.Results[0].Vulnerabilities, nil
}

func matchSBOMFile(ctx context.Context, path string) ([]Vulnerability, error) {
	grype, err := exec.LookPath("grype")
	if err != nil {
		return nil, fmt.Errorf("%w: grype is not installed", ErrMatchUnavailable)
	}
	return runGrype(ctx, grype, path)
}

func grypeInstalled() bool {
	_, err := exec.LookPath("grype")
	return err == nil
}
