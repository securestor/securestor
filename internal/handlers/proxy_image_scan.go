package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/registry"
)

// Images from a remote registry are scanned as a whole. A client asks for the index of a tag, then
// for the manifest of its platform, then for the layers. The second request says which image is
// pulled: it fetches the layers into the cache, where the client finds them next, and waits for
// the scan. The result belongs to the digest, so a tag that moves cannot inherit one.

// imageScanTimeout is the least time an image's scan gets, once it is downloaded. Images are much
// larger than the packages DOWNLOAD_GATE_SCAN_TIMEOUT is meant for.
const imageScanTimeout = 10 * time.Minute

// errImageDownload says that it was not the scan that failed.
var errImageDownload = errors.New("the image could not be downloaded")

// proxiedManifest is a manifest in the proxy cache.
type proxiedManifest struct {
	image  *registry.RemoteImage // nil for an index
	err    error                 // it could not be read
	repo   string
	digest string
	key    string // the cache key of the manifest by digest, which has the scan result

	tenantID     uuid.UUID // who asked for it
	repositoryID uuid.UUID // through which remote repository, if any
	thisServer   bool      // keep the layers out of the shared tier: the repository is confined
}

func dockerManifestPath(repo, ref string) string { return "v2/" + repo + "/manifests/" + ref }

func readProxiedManifest(tenantID uuid.UUID, spec *proxySpec, entry *proxyCacheEntry, file io.ReaderAt) *proxiedManifest {
	m := &proxiedManifest{repo: spec.dockerRepo, digest: entryDockerDigest(entry), tenantID: tenantID, repositoryID: spec.repositoryID, thisServer: spec.thisServer}
	m.key = "docker:" + dockerManifestPath(m.repo, m.digest)
	body, err := io.ReadAll(io.NewSectionReader(file, 0, min(entry.Size, proxyMaxDockerManifest)))
	if err == nil {
		m.image, err = registry.ParseRemoteImage(body, m.digest, entry.ContentType)
	}
	m.err = err
	return m
}

// recordManifest stores the tenant's rows for a requested manifest: the one asked for and, for an
// image asked for by tag, the one by digest. They exist before a scan result is recorded, and a
// tag that moved is reset before its state is read.
func (h *RemoteProxyHandler) recordManifest(tenantID uuid.UUID, spec *proxySpec, cacheKey string, entry *proxyCacheEntry, m *proxiedManifest) {
	if m.key != cacheKey {
		h.persistCachedArtifact(tenantID, spec, cacheKey, entry)
	}
	if m.key != cacheKey && (m.image == nil || spec.head) {
		return
	}
	own := *spec
	own.artifactPath = dockerManifestPath(m.repo, m.digest)
	own.dockerDigest, own.mutable = m.digest, false
	own.scanned = m.image != nil
	if m.key != cacheKey && h.store != nil {
		stored := *entry
		stored.Key, stored.ExpiresAt = m.key, time.Now().Add(h.cfg.artifactTTL)
		if err := h.store.adopt(&stored); err != nil {
			slog.Warn("could not cache a manifest by its digest", "cache_key", m.key, "error", err)
		}
	}
	h.persistCachedArtifact(tenantID, &own, m.key, entry)
}

// checkDockerManifest gates a proxied manifest for one tenant. An image is scanned first if the
// tenant has no result for it. If the same digest is a hosted image in this tenant, that image's
// result decides. An index is only refused if it is quarantined: which of its images is wanted is
// not known yet. Lookup errors fail closed.
func (h *RemoteProxyHandler) checkDockerManifest(ctx context.Context, tenantID uuid.UUID, cacheKey string, m *proxiedManifest, head bool) proxyCheck {
	policy := h.gate.Policy()
	name := m.repo + "@" + m.digest
	verdict := func(policy downloadgate.Policy, state downloadgate.ScanState) downloadgate.Verdict {
		return h.evaluateAndReport(policy, state, tenantID, cacheKey, name, "docker")
	}
	if m.err != nil {
		slog.WarnContext(ctx, "download gate could not read a manifest", "cache_key", cacheKey, "error", m.err)
		return proxyCheck{verdict: verdict(policy, downloadgate.ScanState{ScanFailed: true})}
	}

	state, _, err := h.gateCachedState(ctx, tenantID, m.key)
	if m.key != cacheKey && err == nil {
		var tag downloadgate.ScanState
		tag, _, err = h.gateCachedState(ctx, tenantID, cacheKey)
		state.Quarantined = state.Quarantined || tag.Quarantined
	}
	if err != nil {
		slog.WarnContext(ctx, "download gate could not read scan state", "cache_key", cacheKey, "error", err)
		return proxyCheck{verdict: verdict(policy, downloadgate.ScanState{ScanFailed: true})}
	}

	if !state.Quarantined && tenantID != uuid.Nil && h.lookupHostedImage != nil {
		hosted, err := h.lookupHostedImage(ctx, tenantID, m.digest)
		if err != nil {
			slog.WarnContext(ctx, "download gate hosted image lookup failed", "image", name, "error", err)
			return proxyCheck{verdict: verdict(policy, downloadgate.ScanState{ScanFailed: true})}
		}
		if hosted != nil {
			gerr := h.gate.CheckArtifact(ctx, hosted)
			var be *downloadgate.BlockedError
			switch {
			case gerr == nil:
				return proxyCheck{}
			case errors.As(gerr, &be):
				return proxyCheck{verdict: downloadgate.Verdict{Blocked: true, Reason: be.Reason}}
			}
			slog.WarnContext(ctx, "download gate evaluating hosted image failed", "image", name, "error", gerr)
			return proxyCheck{verdict: verdict(policy, downloadgate.ScanState{ScanFailed: true})}
		}
	}

	// Nothing to judge yet: the request for the image itself decides
	later := policy
	later.BlockUnscanned, later.RequireMalwareScan = false, false
	if m.image == nil {
		return proxyCheck{verdict: verdict(later, downloadgate.ScanState{Quarantined: state.Quarantined})}
	}
	needed := !state.Scanned || policy.RequireMalwareScan && !state.MalwareScanned && h.malwareAvailable()
	if !needed || state.Quarantined || h.scanFile == nil {
		return proxyCheck{verdict: verdict(policy, state)}
	}
	if head { // Asking whether an image exists does not download it
		return proxyCheck{verdict: verdict(later, downloadgate.ScanState{})}
	}

	var result proxyCheck
	found, leader, err := h.gateScans.do(ctx, tenantID.String()+"|"+m.key, func() (proxyScanResult, error) {
		// Not the request's context: see checkProxied
		return h.scanImage(context.WithoutCancel(ctx), m)
	})
	if err != nil {
		slog.WarnContext(ctx, "download gate image scan failed", "image", name, "error", err)
		state = downloadgate.ScanState{ScanFailed: true}
		result.scanFailed = leader
	} else {
		state = found.state()
		if leader {
			result.scanned = &found
		}
	}
	result.verdict = verdict(policy, state)
	if errors.Is(err, errImageDownload) && result.verdict.Blocked {
		return proxyCheck{unavailable: err}
	}
	return result
}

// scanImage downloads the image's layers into the cache and scans it.
func (h *RemoteProxyHandler) scanImage(ctx context.Context, m *proxiedManifest) (proxyScanResult, error) {
	if err := h.fetchBlobs(ctx, m); err != nil {
		return proxyScanResult{}, err
	}
	limit := max(h.gate.Policy().ScanTimeout, imageScanTimeout)
	ctx, err := h.zones.withLimits(ctx, m.tenantID, m.repositoryID)
	if err != nil {
		return proxyScanResult{}, err
	}
	return h.inScanSlot(ctx, limit, func(ctx context.Context) (proxyScanResult, error) {
		scanType, file, cleanup, err := h.writeImage(m)
		if err != nil {
			return proxyScanResult{}, err
		}
		defer cleanup()
		return h.scanFile(ctx, scanType, filepath.Base(file), file)
	})
}

// writeImage writes the image, whose layers are in the cache, to a temporary file for the scanners.
func (h *RemoteProxyHandler) writeImage(m *proxiedManifest) (scanType, file string, cleanup func(), err error) {
	maxBlob := h.cfg.maxArtifactBytes
	if maxBlob <= 0 {
		maxBlob = math.MaxInt64 / 16
	}
	dir, err := os.MkdirTemp("", "securestor-image-*")
	if err != nil {
		return "", "", nil, fmt.Errorf("create temp dir: %w", err)
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
			err = fmt.Errorf("prepare %s@%s for scanning: %w", m.repo, m.digest, err)
		}
	}()
	part := filepath.Join(dir, "part")
	out, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", "", nil, err
	}
	scanType, name, err := m.image.WriteScanFile(out, maxBlob, func(digest string) (io.ReadCloser, int64, error) {
		return h.openCachedBlob(m.repo, digest)
	})
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", "", nil, err
	}
	file = filepath.Join(dir, name) // the scanners go by the name
	if err := os.Rename(part, file); err != nil {
		return "", "", nil, err
	}
	return scanType, file, func() { os.RemoveAll(dir) }, nil
}

// isImageDigest reports whether a cached item is a manifest by digest. Only those have scan results
// that count: a tag can lead to several images.
func isImageDigest(artifactType, artifactPath string) bool {
	return artifactType == "docker" && strings.Contains(artifactPath, "/manifests/sha256:")
}

// CachedImage writes a cached image to a temporary file for the scanners. Layers that are no longer
// in the cache are downloaded again.
func (h *RemoteProxyHandler) CachedImage(ctx context.Context, tenantID uuid.UUID, artifactPath string) (scanType, file string, cleanup func(), err error) {
	repo, digest, _ := strings.Cut(strings.TrimPrefix(artifactPath, "v2/"), "/manifests/")
	spec := &proxySpec{artifactType: "docker", artifactPath: artifactPath, dockerRepo: repo, dockerDigest: digest}
	spec.ownedBy(ctx)
	entry, ok := h.store.lookup(spec.cacheKey())
	if !ok {
		return "", "", nil, errors.New("the manifest is no longer in the cache")
	}
	f, err := os.Open(h.store.objectPath(entry.Object))
	if err != nil {
		return "", "", nil, err
	}
	defer f.Close()
	m := readProxiedManifest(tenantID, spec, entry, f)
	if m.err != nil {
		return "", "", nil, m.err
	}
	if m.image == nil {
		return "", "", nil, errors.New("the manifest is an index, not an image")
	}
	if err := h.fetchBlobs(ctx, m); err != nil {
		return "", "", nil, err
	}
	return h.writeImage(m)
}

// fetchBlobs makes sure the config and the layers are in the cache, three downloads at a time like
// Docker. The client's requests will find them there, so what follows a download happens here.
func (h *RemoteProxyHandler) fetchBlobs(ctx context.Context, m *proxiedManifest) error {
	digests, foreign := m.image.Blobs()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 3)
	errs := make([]error, len(digests))
	for i, digest := range digests {
		slots <- struct{}{}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			spec := h.dockerBlobSpec(m.repo, digest)
			spec.repositoryID, spec.thisServer = m.repositoryID, m.thisServer
			key := spec.cacheKey()
			if _, ok := h.store.lookup(key); ok { // expired or not: its digest is its name
				h.store.touch(key)
				return
			}
			entry, leader, err := h.flights.do(ctx, key, func() (*proxyCacheEntry, error) { return h.fetchAndStore(spec, key) })
			var status *upstreamStatusError
			if foreign[digest] && errors.As(err, &status) && status.status == http.StatusNotFound {
				return // a layer of Windows itself: the registry only has a link to it
			}
			if err != nil {
				errs[i] = fmt.Errorf("%w: layer %s: %w", errImageDownload, digest, err)
				cancel()
			} else if leader {
				go h.afterServe(m.tenantID, spec, key, entry, nil, proxyCheck{}, entry.origin == "remote")
			}
		}()
	}
	wg.Wait()
	for _, err := range errs { // the first failure, not the downloads it stopped
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	return errors.Join(errs...)
}

func (h *RemoteProxyHandler) openCachedBlob(repo, digest string) (io.ReadCloser, int64, error) {
	entry, ok := h.store.lookup(h.dockerBlobSpec(repo, digest).cacheKey())
	if !ok {
		return nil, 0, registry.ErrNotFound
	}
	f, err := os.Open(h.store.objectPath(entry.Object))
	if err != nil {
		return nil, 0, err
	}
	return f, entry.Size, nil
}

// showImageScan copies an image's result to the tags that lead to it, for people to see. The gate
// does not go by them: a tag can lead to several images.
func (h *RemoteProxyHandler) showImageScan(ctx context.Context, tenantID uuid.UUID, m *proxiedManifest) {
	if h.repo == nil || tenantID == uuid.Nil {
		return
	}
	keys, err := h.repo.CachedImageTags(ctx, tenantID, dockerManifestPath(m.repo, ""))
	var tags []string
	for _, key := range keys {
		if h.leadsTo(key, m.digest) {
			tags = append(tags, key)
		}
	}
	if err == nil && len(tags) > 0 {
		err = h.repo.CopyCachedScan(ctx, tenantID, m.key, tags)
	}
	if err != nil {
		slog.Warn("could not show an image's scan on its tags", "cache_key", m.key, "error", err)
	}
}

// leadsTo reports whether the cached tag is the manifest with the digest, or an index of it.
func (h *RemoteProxyHandler) leadsTo(tagKey, digest string) bool {
	entry, ok := h.store.lookup(tagKey)
	if !ok {
		return false
	}
	if entryDockerDigest(entry) == digest {
		return true
	}
	body, err := readFileLimited(h.store.objectPath(entry.Object), proxyMaxDockerManifest)
	if err != nil {
		return false
	}
	var index struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	return json.Unmarshal(body, &index) == nil &&
		slices.ContainsFunc(index.Manifests, func(d struct {
			Digest string `json:"digest"`
		}) bool {
			return d.Digest == digest
		})
}
