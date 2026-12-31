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
	"github.com/securestor/securestor/internal/virtualrepo"
)

// referrerReadAttempts is how many scans may end with read errors
// before the API is enabled anyway, so that one manifest that can never be
// read does not keep it off. With the delays below that is about 30 minutes.
const referrerReadAttempts = 10

// RunReferrerActivation repeats the startup scan until this server can enable
// referrers. Until then clients keep using the fallback tags.
func (s *Service) RunReferrerActivation(ctx context.Context) {
	s.runReferrerActivation(ctx, 30*time.Second, s.BackfillReferrerSubjects)
}

func (s *Service) runReferrerActivation(ctx context.Context, delay time.Duration, scan func(context.Context) (ReferrerBackfill, error)) {
	incomplete := 0
	for ctx.Err() == nil {
		result, err := scan(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil && (result.State == "scan_finished" || result.State == "finished_with_warnings") {
			if result.ReadErrors > 0 {
				incomplete++
			}
			if result.ReadErrors == 0 || incomplete == referrerReadAttempts {
				s.referrersEnabled.Store(true)
				if result.ReadErrors > 0 {
					slog.WarnContext(ctx, "referrers API enabled, but some older referrers could not be read and may not be listed", "component", "registry", "read_errors", result.ReadErrors)
				} else {
					slog.InfoContext(ctx, "referrers API enabled", "component", "registry", "state", result.State)
				}
				return
			}
		}
		level, fields := slog.LevelInfo, []any{"component", "registry", "state", result.State, "read_errors", result.ReadErrors, "next_interval", delay}
		if err != nil {
			level, fields = slog.LevelWarn, append(fields, "error", err)
		}
		slog.Log(ctx, level, "the referrer subject backfill will run again", fields...)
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

// referrerRecord is a manifest with a subject, and the repository it is in.
type referrerRecord struct {
	repo     *models.Repository
	artifact *models.Artifact
}

// referrerRecords returns the manifests of image that are recorded with
// subject. In a virtual repository it asks each hosted member: the backend's
// merged list has a tag once, but two members can use it for different referrers.
func (s *Service) referrerRecords(ctx context.Context, repo *models.Repository, image, subject string) ([]referrerRecord, error) {
	members, rv := []*models.Repository{repo}, &resolvedVirtual{}
	if virtualrepo.IsVirtual(repo) {
		rv = virtualFrom(ctx, repo)
		members = rv.hosted
	}
	var out []referrerRecord
	for _, m := range members {
		list, err := s.Backend.ListRecords(ctx, m, image)
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			if a.Metadata["registry"] == "native" && a.Metadata["artifact_type"] == "manifest" && a.Metadata["subject_digest"] == subject && rv.allows(a) {
				out = append(out, referrerRecord{m, a})
			}
		}
	}
	return out, nil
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
	records, err := s.referrerRecords(ctx, repo, d.image, d.ref)
	if err != nil {
		dockerError(c, http.StatusInternalServerError, "UNKNOWN", "failed to list referrers")
		return
	}
	manifests := make([]descriptor, 0)
	seen := map[string]bool{}
	for _, r := range records {
		a := r.artifact
		if seen[a.Checksum] {
			continue
		}
		warn := func(reason string) {
			slog.WarnContext(ctx, reason, "component", "registry", "artifact_id", a.ID, "digest", a.Checksum)
		}
		body, err := s.getBlob(ctx, r.repo, manifestID(a.Checksum))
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
		seen[a.Checksum] = true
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
