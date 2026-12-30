package registry

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/models"
)

// RunReferrerActivation retries the startup scan until this server can enable
// referrers. A replica that finds the lock busy continues using fallback tags.
func (s *Service) RunReferrerActivation(ctx context.Context) {
	s.runReferrerActivation(ctx, 30*time.Second)
}

func (s *Service) runReferrerActivation(ctx context.Context, delay time.Duration) {
	for ctx.Err() == nil {
		result, err := s.BackfillReferrerSubjects(ctx)
		if err == nil && (result.State == "scan_finished" || result.State == "finished_with_warnings") {
			s.referrersEnabled.Store(true)
			slog.InfoContext(ctx, "referrers API enabled", "component", "registry", "state", result.State)
			return
		}
		if ctx.Err() != nil {
			return
		}
		slog.InfoContext(ctx, "retrying referrer subject backfill", "component", "registry", "state", result.State, "next_interval", delay, "error", err)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(2*delay, 5*time.Minute)
	}
}

func (s *Service) dockerReferrers(c *gin.Context, repo *models.Repository, d dockerPath) {
	ctx := c.Request.Context()
	if !digestRe.MatchString(d.ref) {
		dockerError(c, http.StatusBadRequest, "DIGEST_INVALID", "only sha256 digests are supported")
		return
	}
	if !s.referrersEnabled.Load() {
		dockerError(c, http.StatusNotFound, "UNSUPPORTED", "the referrers API is not enabled yet; use the fallback tag")
		return
	}
	artifacts, err := s.Backend.ListArtifacts(ctx, repo, d.image)
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to list referrers")
		return
	}
	manifests := make([]descriptor, 0)
	seen := map[string]bool{}
	for _, a := range artifacts {
		if a.Metadata["registry"] != "native" || a.Metadata["artifact_type"] != "manifest" || a.Metadata["subject_digest"] != d.ref || seen[a.Checksum] {
			continue
		}
		seen[a.Checksum] = true
		warn := func(reason string) {
			slog.WarnContext(ctx, reason, "component", "registry", "artifact_id", a.ID, "digest", a.Checksum)
		}
		body, err := s.getBlob(ctx, repo, manifestID(a.Checksum))
		if errors.Is(err, ErrNotFound) {
			warn("referrer manifest not found")
			continue
		}
		if err != nil {
			dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to read referrer manifest")
			return
		}
		if sha256Digest(body) != a.Checksum {
			warn("referrer manifest digest mismatch")
			continue
		}
		var doc manifestDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			warn("referrer manifest could not be parsed")
			continue
		}
		if doc.Subject == nil || doc.Subject.Digest != d.ref {
			warn("referrer manifest subject mismatch")
			continue
		}
		mediaType := doc.MediaType
		if mediaType == "" {
			mediaType, _ = a.Metadata["media_type"].(string)
		}
		if mediaType == "" {
			mediaType = mtOCIManifest
		}
		artifactType := doc.ArtifactType
		if doc.Config != nil && artifactType == "" {
			artifactType = doc.Config.MediaType
		}
		manifests = append(manifests, descriptor{MediaType: mediaType, Digest: a.Checksum, Size: int64(len(body)), ArtifactType: artifactType, Annotations: doc.Annotations})
	}
	// Decide fallback before filtering: a filter miss is a valid empty index.
	if len(manifests) == 0 && remoteMember(ctx, repo) != nil {
		dockerError(c, http.StatusNotFound, "UNSUPPORTED", "the referrers API is not available for remote repositories; use the fallback tag")
		return
	}
	if artifactType, present := c.GetQuery("artifactType"); present {
		filtered := make([]descriptor, 0)
		for _, m := range manifests {
			if m.ArtifactType == artifactType {
				filtered = append(filtered, m)
			}
		}
		manifests = filtered
		c.Header("OCI-Filters-Applied", "artifactType")
	}
	body, err := json.Marshal(struct {
		SchemaVersion int          `json:"schemaVersion"`
		MediaType     string       `json:"mediaType"`
		Manifests     []descriptor `json:"manifests"`
	}{2, mtOCIIndex, manifests})
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to encode referrers")
		return
	}
	c.Data(http.StatusOK, mtOCIIndex, body)
}
