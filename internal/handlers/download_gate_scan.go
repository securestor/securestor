package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scanner"
)

// proxyScanResult is what one scan of a proxied artifact found.
type proxyScanResult struct {
	Counts    downloadgate.Counts
	Malware   int    // ClamAV detections
	Signature string // the first detection's signature
	// MalwareScanned: ClamAV checked the file. False without ClamAV; an error fails the scan.
	MalwareScanned bool
}

// state is the download gate's view of the result.
func (r proxyScanResult) state() downloadgate.ScanState {
	return downloadgate.ScanState{Scanned: true, Counts: r.Counts, Malware: r.Malware, MalwareScanned: r.MalwareScanned}
}

// malwareReason is the quarantine reason recorded for a detection.
func (r proxyScanResult) malwareReason() string {
	if r.Signature == "" {
		return fmt.Sprintf("malware detected (%d detection(s))", r.Malware)
	}
	return fmt.Sprintf("malware detected: %s (%d detection(s))", r.Signature, r.Malware)
}

// scanArtifactBytes writes data to a temporary file named after the artifact
// and runs every scanner registered for its type, plus ClamAV when installed.
func scanArtifactBytes(ctx context.Context, sm *scanner.ScannerManager, mw *scanner.MalwareEngine, artifactType, artifactPath string, data []byte) (proxyScanResult, error) {
	if sm == nil {
		return proxyScanResult{}, errors.New("no scanner manager configured")
	}

	file, cleanup, err := writeTempArtifact(artifactPath, data)
	if err != nil {
		return proxyScanResult{}, err
	}
	defer cleanup()
	return scanTempArtifact(ctx, mw, file, func(ctx context.Context) (downloadgate.Counts, error) {
		return scanVulnerabilities(ctx, sm, artifactType, file)
	})
}

// scanArtifactFile scans an artifact already on disk (e.g. a proxy cache object,
// which is named by digest) under the artifact's real file name.
func scanArtifactFile(ctx context.Context, sm *scanner.ScannerManager, mw *scanner.MalwareEngine, artifactType, artifactPath, src string) (proxyScanResult, error) {
	if sm == nil {
		return proxyScanResult{}, errors.New("no scanner manager configured")
	}

	file, cleanup, err := linkTempArtifact(artifactPath, src)
	if err != nil {
		return proxyScanResult{}, err
	}
	defer cleanup()
	return scanTempArtifact(ctx, mw, file, func(ctx context.Context) (downloadgate.Counts, error) {
		return scanVulnerabilities(ctx, sm, artifactType, file)
	})
}

// scanTempArtifact runs the vulnerability scanners and ClamAV side by side.
// A detection is reported even when the vulnerability scan failed, since it
// alone decides the download. A ClamAV error fails the scan (unknown is not
// clean); a server without ClamAV scans for vulnerabilities only.
func scanTempArtifact(ctx context.Context, mw *scanner.MalwareEngine, file string, scanVulns func(context.Context) (downloadgate.Counts, error)) (proxyScanResult, error) {
	var (
		wg        sync.WaitGroup
		mwReport  *scanner.MalwareReport
		mwErr     error
		mwRunning = mw != nil && mw.Available()
	)
	if mwRunning {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mwReport, mwErr = mw.Scan(ctx, file)
		}()
	} else {
		logMalwareUnavailable(mw)
	}

	counts, vulnErr := scanVulns(ctx)
	wg.Wait()

	res := proxyScanResult{Counts: counts}
	if mwRunning && mwErr == nil && mwReport != nil {
		res.Malware, res.MalwareScanned = len(mwReport.Detections), true
		if res.Malware > 0 {
			res.Signature = mwReport.Detections[0].Signature
			return res, nil
		}
	}
	if vulnErr != nil {
		return proxyScanResult{}, vulnErr
	}
	if mwErr != nil {
		return proxyScanResult{}, fmt.Errorf("malware scan: %w", mwErr)
	}
	return res, nil
}

func scanVulnerabilities(ctx context.Context, sm *scanner.ScannerManager, artifactType, file string) (downloadgate.Counts, error) {
	results, err := sm.ScanWithAll(ctx, file, artifactType)
	if err != nil {
		return downloadgate.Counts{}, err
	}
	if len(results) == 0 {
		// Don't report "clean" when nothing actually scanned the file.
		return downloadgate.Counts{}, fmt.Errorf("no scanner produced a result for %s artifacts", artifactType)
	}

	var severities []string
	if agg := sm.AggregateScanResults(results); agg != nil {
		for _, v := range agg.Vulnerabilities {
			severities = append(severities, v.Severity)
		}
	}
	return downloadgate.CountSeverities(severities), nil
}

var malwareUnavailableOnce sync.Once

// logMalwareUnavailable says once per process that proxied downloads are not
// checked for malware.
func logMalwareUnavailable(mw *scanner.MalwareEngine) {
	malwareUnavailableOnce.Do(func() {
		name := "clamscan"
		if mw != nil {
			name = mw.Name()
		}
		slog.Warn("ClamAV is not installed: proxied downloads are scanned for vulnerabilities but not for malware", "engine", name)
	})
}

// safeArtifactFileName is the artifact's base name (scanners use the extension
// to pick an analyzer); filepath.Base strips any directory parts.
func safeArtifactFileName(artifactPath string) string {
	name := filepath.Base(filepath.Clean("/" + artifactPath))
	if name == "/" || name == "." || name == "" {
		name = "artifact"
	}
	return name
}

// writeTempArtifact writes data to a private temp file named after the
// artifact (scanners use the extension to pick an analyzer).
func writeTempArtifact(artifactPath string, data []byte) (file string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "securestor-scan-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup = func() { os.RemoveAll(dir) }

	file = filepath.Join(dir, safeArtifactFileName(artifactPath))
	if err := os.WriteFile(file, data, 0o600); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("write temp file: %w", err)
	}
	return file, cleanup, nil
}

// linkTempArtifact exposes src under the artifact's name in a private temp dir,
// hard-linking when possible and copying (streamed) otherwise.
func linkTempArtifact(artifactPath, src string) (file string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "securestor-scan-*")
	if err != nil {
		return "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	cleanup = func() { os.RemoveAll(dir) }

	file = filepath.Join(dir, safeArtifactFileName(artifactPath))
	if os.Link(src, file) == nil {
		return file, cleanup, nil
	}
	if err := copyFile(src, file); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("copy to temp file: %w", err)
	}
	return file, cleanup, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// SetDownloadGate enables vulnerability checks on proxied downloads.
func (h *RemoteProxyHandler) SetDownloadGate(gate *downloadgate.Gate) {
	h.gate = gate
	if gate == nil {
		return
	}
	if h.scanFile == nil {
		h.scanFile = func(ctx context.Context, artifactType, artifactPath, file string) (proxyScanResult, error) {
			return scanArtifactFile(ctx, h.scanManager, h.malware, artifactType, artifactPath, file)
		}
	}
	if h.gateCachedState == nil {
		h.gateCachedState = gate.CachedState
	}
	if h.gateRecordScan == nil {
		h.gateRecordScan = gate.RecordCachedScan
	}
	if h.gateRecordFailure == nil {
		h.gateRecordFailure = gate.RecordCachedScanFailure
	}
}

func (h *RemoteProxyHandler) malwareAvailable() bool {
	return h.malware != nil && h.malware.Available()
}

func (h *RemoteProxyHandler) gateEnabled() bool {
	return h.gate != nil && h.gate.Policy().Enabled() && h.gateCachedState != nil
}

// scanFlights lets requests for one item that is being scanned wait for that scan.
type scanFlights struct {
	mu    sync.Mutex
	calls map[string]*scanFlight
}

type scanFlight struct {
	done chan struct{}
	res  proxyScanResult
	err  error
}

// do runs fn once per key at a time; leader reports whether this caller ran it. Callers that
// joined stop waiting when ctx ends, the leader does not.
func (g *scanFlights) do(ctx context.Context, key string, fn func() (proxyScanResult, error)) (res proxyScanResult, leader bool, err error) {
	g.mu.Lock()
	if f, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-f.done:
			return f.res, false, f.err
		case <-ctx.Done():
			return proxyScanResult{}, false, ctx.Err()
		}
	}
	f := &scanFlight{done: make(chan struct{}), err: errors.New("scan did not finish")} // kept if fn panics
	if g.calls == nil {
		g.calls = map[string]*scanFlight{}
	}
	g.calls[key] = f
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		close(f.done)
	}()
	f.res, f.err = fn()
	return f.res, true, f.err
}

// defaultScanConcurrency is a quarter of the CPUs: a scan runs several multi-threaded scanners
// at once, so more scans at a time only make each one slower.
func defaultScanConcurrency() int { return max(2, runtime.GOMAXPROCS(0)/4) }

// ScanConcurrency is how many proxied packages are scanned at once.
func (h *RemoteProxyHandler) ScanConcurrency() int { return cap(h.scanSlots) }

// scanInSlot scans a file once fewer than scanConcurrency scans are running. npm downloads 15
// packages at a time; scanning them all at once would push every scan past its time limit, and
// a scan that timed out blocks the download. The limit starts when the scan does.
func (h *RemoteProxyHandler) scanInSlot(ctx context.Context, artifactType, artifactPath, file string) (proxyScanResult, error) {
	select {
	case h.scanSlots <- struct{}{}:
	case <-ctx.Done():
		return proxyScanResult{}, ctx.Err()
	}
	defer func() { <-h.scanSlots }()
	ctx, cancel := context.WithTimeout(ctx, h.gate.Policy().ScanTimeout)
	defer cancel()
	return h.scanFile(ctx, artifactType, artifactPath, file)
}

// proxyCheck is the outcome of checking a proxied artifact.
type proxyCheck struct {
	verdict    downloadgate.Verdict
	scanned    *proxyScanResult // set when this request ran a new scan
	scanFailed bool             // this request ran a scan and it failed
}

// checkProxied evaluates a proxied artifact for one tenant, scanning the file on
// disk first if that tenant has no completed scan yet and it is a package file the
// scanners understand. Unknown state fails closed (ScanFailed).
func (h *RemoteProxyHandler) checkProxied(ctx context.Context, tenantID uuid.UUID, artifactType, artifactPath, cacheKey, file string) proxyCheck {
	policy := h.gate.Policy()

	state, _, err := h.gateCachedState(ctx, tenantID, cacheKey)
	if err != nil {
		slog.WarnContext(ctx, "download gate could not read scan state", "cache_key", cacheKey, "error", err)
		// Unknown is not clean: fail closed like a failed scan
		state = downloadgate.ScanState{ScanFailed: true}
	}

	var result proxyCheck
	needed := !state.Scanned
	if policy.RequireMalwareScan && !state.MalwareScanned && h.malwareAvailable() {
		needed = true // scanned before ClamAV was installed
	}
	// Docker layer blobs can't be judged one at a time, so images rely on stored results.
	if needed && !state.Quarantined && artifactType != "docker" && h.shouldScan(artifactPath) && h.scanFile != nil {
		found, leader, err := h.gateScans.do(ctx, tenantID.String()+"|"+cacheKey, func() (proxyScanResult, error) {
			// Not the request's context: a scan can take longer than a client waits (pip
			// gives up after 15 seconds). It finishes anyway, so the client's retry is served.
			return h.scanInSlot(context.WithoutCancel(ctx), artifactType, artifactPath, file)
		})
		// Only the request that ran the scan records its outcome
		if err != nil {
			slog.WarnContext(ctx, "download gate scan failed", "cache_key", cacheKey, "error", err)
			state = downloadgate.ScanState{ScanFailed: true}
			result.scanFailed = leader
		} else {
			state = found.state()
			if leader {
				result.scanned = &found
			}
		}
	}

	result.verdict = h.evaluateAndReport(policy, state, tenantID, cacheKey, artifactPath, artifactType)
	return result
}

// checkDockerManifest gates a proxied image manifest for one tenant. It combines
// the tenant's state for the tag key and for the manifest digest, and, when the
// same digest is a hosted image in this tenant, that image's scan result. Lookup
// errors fail closed.
func (h *RemoteProxyHandler) checkDockerManifest(ctx context.Context, tenantID uuid.UUID, repo, cacheKey, digest string) proxyCheck {
	policy := h.gate.Policy()
	name := repo + "@" + digest

	keys := []string{cacheKey}
	if digestKey := "docker:v2/" + repo + "/manifests/" + digest; digest != "" && digestKey != cacheKey {
		keys = append(keys, digestKey)
	}
	var states []downloadgate.ScanState
	for _, key := range keys {
		st, _, err := h.gateCachedState(ctx, tenantID, key)
		if err != nil {
			slog.WarnContext(ctx, "download gate could not read scan state", "cache_key", key, "error", err)
			st = downloadgate.ScanState{ScanFailed: true}
		}
		states = append(states, st)
	}
	merged := mergeScanStates(states...)

	if !merged.Quarantined && !merged.ScanFailed && digest != "" && tenantID != uuid.Nil && h.lookupHostedImage != nil {
		hosted, err := h.lookupHostedImage(ctx, tenantID, digest)
		switch {
		case err != nil:
			slog.WarnContext(ctx, "download gate hosted image lookup failed", "image", name, "error", err)
			merged = mergeScanStates(merged, downloadgate.ScanState{ScanFailed: true})
		case hosted != nil:
			// The same image is hosted and scanned here: its result is authoritative.
			if gerr := h.gate.CheckArtifact(ctx, hosted); gerr != nil {
				var be *downloadgate.BlockedError
				if errors.As(gerr, &be) {
					return proxyCheck{verdict: downloadgate.Verdict{Blocked: true, Reason: be.Reason}}
				}
				slog.WarnContext(ctx, "download gate evaluating hosted image failed", "image", name, "error", gerr)
				return proxyCheck{verdict: h.evaluateAndReport(policy, downloadgate.ScanState{ScanFailed: true}, tenantID, cacheKey, name, "docker")}
			}
			return proxyCheck{}
		}
	}
	return proxyCheck{verdict: h.evaluateAndReport(policy, merged, tenantID, cacheKey, name, "docker")}
}

// mergeScanStates keeps the most restrictive view: quarantine, then a failed
// scan or lookup, then the highest counts of any completed scan.
func mergeScanStates(states ...downloadgate.ScanState) downloadgate.ScanState {
	var out downloadgate.ScanState
	unchecked := false
	for _, s := range states {
		out.MalwareScanFailed = out.MalwareScanFailed || s.MalwareScanFailed
		out.Quarantined = out.Quarantined || s.Quarantined
		out.ScanFailed = out.ScanFailed || s.ScanFailed
		if s.Scanned {
			out.Scanned = true
			unchecked = unchecked || !s.MalwareScanned
			out.Counts.Critical = max(out.Counts.Critical, s.Counts.Critical)
			out.Counts.High = max(out.Counts.High, s.Counts.High)
			out.Counts.Medium = max(out.Counts.Medium, s.Counts.Medium)
			out.Counts.Low = max(out.Counts.Low, s.Counts.Low)
		}
	}
	out.MalwareScanned = out.Scanned && !unchecked
	if out.ScanFailed {
		out.Scanned = false
	}
	return out
}

func (h *RemoteProxyHandler) evaluateAndReport(policy downloadgate.Policy, state downloadgate.ScanState, tenantID uuid.UUID, cacheKey, artifactName, artifactType string) downloadgate.Verdict {
	v := policy.Evaluate(state)
	if v.Blocked {
		slog.Warn("download gate blocked proxied artifact", "cache_key", cacheKey, "tenant_id", tenantID, "reason", v.Reason)
		h.gate.ReportBlocked(downloadgate.BlockEvent{
			TenantID: tenantID, ArtifactID: cacheKey, ArtifactName: artifactName,
			ArtifactType: artifactType, Reason: v.Reason,
		})
	} else if v.Warning {
		slog.Warn("download gate warning for proxied artifact", "cache_key", cacheKey, "tenant_id", tenantID, "reason", v.Reason)
	}
	return v
}

// hostedImageLookup adapts the repository to lookupHostedImage: no hosted
// image with the digest is (nil, nil).
func hostedImageLookup(repo *repository.DownloadGateRepository) func(ctx context.Context, tenantID uuid.UUID, digest string) (*models.Artifact, error) {
	return func(ctx context.Context, tenantID uuid.UUID, digest string) (*models.Artifact, error) {
		a, err := repo.FindHostedDockerImage(ctx, tenantID, digest)
		if errors.Is(err, repository.ErrNotFound) {
			return nil, nil
		}
		return a, err
	}
}

// respondIfBlocked writes a 403 for blocked downloads and a warning header
// for warn-mode violations. It reports whether the request was handled.
func (h *RemoteProxyHandler) respondIfBlocked(c *gin.Context, v downloadgate.Verdict) bool {
	return respondToVerdict(c, v)
}

func respondToVerdict(c *gin.Context, v downloadgate.Verdict) bool {
	if v.Warning {
		c.Header("X-SecureStor-Policy-Warning", v.Reason)
	}
	if !v.Blocked {
		return false
	}
	err := &downloadgate.BlockedError{Reason: v.Reason}
	c.Header("X-SecureStor-Policy", "blocked")
	c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "code": "policy_violation"})
	return true
}
