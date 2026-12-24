package attestation

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// MinCosignVersion is the oldest cosign the server verifies with: v3 reads
// Sigstore bundles by default, and 3.0.4 fixes CVE-2026-22703 in bundle
// verification.
const MinCosignVersion = "3.0.4"

// CosignInfo says whether the server can verify provenance signatures.
type CosignInfo struct {
	Available  bool      `json:"available"`
	Version    string    `json:"version,omitempty"`
	MinVersion string    `json:"min_version"`
	Supported  bool      `json:"supported"`
	Problem    string    `json:"problem,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
	// PostQuantum names the post-quantum scheme checked in-process.
	PostQuantum string `json:"post_quantum"`
}

type cosignProbe struct {
	mu   sync.Mutex
	info *CosignInfo
}

// probeTTL is how long a probe result is reused; installing or upgrading
// cosign is picked up after it without a restart.
const probeTTL = 10 * time.Minute

// Info runs `cosign version --json` (cached) and reports whether the
// installed cosign is new enough.
func (v *CosignVerifier) Info(ctx context.Context) CosignInfo {
	v.probe.mu.Lock()
	defer v.probe.mu.Unlock()
	if v.probe.info != nil && time.Since(v.probe.info.CheckedAt) < probeTTL {
		return *v.probe.info
	}
	info := v.runProbe(ctx)
	v.probe.info = &info
	return info
}

func (v *CosignVerifier) runProbe(ctx context.Context) CosignInfo {
	info := CosignInfo{MinVersion: MinCosignVersion, CheckedAt: time.Now(), PostQuantum: PQAlgorithm}
	if !v.Available() {
		info.Problem = "cosign is not installed on the server; provenance signatures cannot be verified"
		return info
	}
	info.Available = true
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := toolenv.Command(cctx, v.Binary, "version", "--json").Output()
	if err != nil {
		info.Problem = fmt.Sprintf("cosign version could not run: %v", err)
		return info
	}
	var ver struct {
		GitVersion string `json:"gitVersion"`
	}
	if err := json.Unmarshal(out, &ver); err != nil || ver.GitVersion == "" {
		info.Problem = "cosign version did not report a version"
		return info
	}
	info.Version = ver.GitVersion
	if !VersionAtLeast(ver.GitVersion, MinCosignVersion) {
		info.Problem = fmt.Sprintf("cosign %s is too old; provenance verification needs v%s or later", ver.GitVersion, MinCosignVersion)
		return info
	}
	info.Supported = true
	return info
}

// VersionAtLeast compares "v3.1.6" style versions; pre-release and build
// suffixes are ignored. An unparsable version is never at least anything.
func VersionAtLeast(have, want string) bool {
	h, ok1 := semver(have)
	w, ok2 := semver(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := range h {
		if h[i] != w[i] {
			return h[i] > w[i]
		}
	}
	return true
}

func semver(s string) ([3]int, bool) {
	var out [3]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}
