package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/vulndb"
)

type vulnerabilityDatabase interface {
	Sources(ctx context.Context) ([]vulndb.Source, error)
	Summary(ctx context.Context, tenantID uuid.UUID) (vulndb.Summary, error)
	Comparisons(ctx context.Context, tenantID uuid.UUID, limit int) ([]vulndb.ArtifactComparison, error)
}

// SetVulnerabilityDatabase shows the state of SecureStor's own vulnerability
// database, and how its findings compare with the scanners'.
func (h *SecurityToolsHandler) SetVulnerabilityDatabase(db vulnerabilityDatabase) { h.vulnDB = db }

const maxComparisons = 100

// GetVulnerabilityDatabase handles GET /security-tools/vulnerability-database:
// the database's state, and the caller's artifacts where it and the scanners
// disagree.
func (h *SecurityToolsHandler) GetVulnerabilityDatabase(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	if h.vulnDB == nil {
		c.JSON(http.StatusOK, gin.H{"enabled": false})
		return
	}
	ctx := c.Request.Context()
	sources, err := h.vulnDB.Sources(ctx)
	var summary vulndb.Summary
	if err == nil {
		summary, err = h.vulnDB.Summary(ctx, tenantID)
	}
	var artifacts []vulndb.ArtifactComparison
	if err == nil {
		artifacts, err = h.vulnDB.Comparisons(ctx, tenantID, maxComparisons)
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the vulnerability database")
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": true, "sources": sources, "summary": summary, "artifacts": artifacts})
}

func (h *SecurityToolsHandler) vulnerabilityDatabaseSettings(ctx context.Context, tenantID uuid.UUID) (SettingGroup, error) {
	group := SettingGroup{Title: "SecureStor vulnerability database (trial)"}
	sources, err := h.vulnDB.Sources(ctx)
	if err != nil {
		return group, err
	}
	summary, err := h.vulnDB.Summary(ctx, tenantID)
	if err != nil {
		return group, err
	}
	group.Items = []Setting{
		{Label: "Database", Value: databaseState(sources), Key: "VULNDB_ENABLED",
			Help: "A copy of OSV, compared with the scanners after each scan. It does not change scan results."},
	}
	if summary.Artifacts == 0 {
		group.Items = append(group.Items, Setting{Label: "Compared with the scanners", Value: "No scans yet"})
		return group, nil
	}
	group.Items = append(group.Items,
		Setting{Label: "Compared with the scanners", Value: fmt.Sprintf("%d artifacts, %d packages", summary.Artifacts, summary.Packages),
			Help: "The latest scan of each artifact."},
		Setting{Label: "Found by both", Value: fmt.Sprint(summary.Both)},
		Setting{Label: "Found only by this database", Value: fmt.Sprint(summary.DatabaseOnly)},
		Setting{Label: "Found only by the scanners", Value: fmt.Sprint(summary.ScannersOnly)},
	)
	return group, nil
}

func databaseState(sources []vulndb.Source) string {
	ready, advisories := 0, 0
	var failed []string
	for _, s := range sources {
		if s.LastSuccess != nil {
			ready++
			advisories += s.Advisories
		}
		if s.LastError != "" {
			failed = append(failed, s.Ecosystem)
		}
	}
	state := fmt.Sprintf("%d advisories for %d of %d package ecosystems", advisories, ready, len(sources))
	if ready == 0 {
		state = "Not downloaded yet"
	}
	if len(failed) > 0 {
		state += ". The last update failed for " + strings.Join(failed, ", ")
	}
	return state
}
