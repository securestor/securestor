package handlers

import (
	"encoding/csv"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

// Artifact list, summary and export share one set of query parameters:
//
//	search          name, version, repository or tag contains this text
//	type            artifact type(s), comma-separated
//	repository_id   one repository
//	repository      repository name(s), comma-separated
//	tag             tag(s), comma-separated: artifacts with any of them
//	compliance      latest audit status(es): compliant, review, non-compliant, pending
//	vulnerabilities critical | high | any | none | malware | failed | unscanned
//	legal_hold      true | false
//	uploaded_after, uploaded_before   RFC 3339 time or YYYY-MM-DD
//	sort_by         name, version, type, repository, size, downloads, uploaded_at, critical
//	sort_order      asc | desc
//	limit, offset   page (list only); limit is 1 to maxArtifactPageSize

const (
	defaultArtifactPageSize = 50
	maxArtifactPageSize     = 200
	defaultExportMaxRows    = 50000
)

var vulnerabilityFilters = map[string]bool{
	"critical": true, "high": true, "any": true, "has_vulnerabilities": true,
	"none": true, "malware": true, "failed": true, "unscanned": true,
}

var complianceFilters = map[string]bool{"compliant": true, "review": true, "non-compliant": true, "pending": true}

// artifactListFilter reads the list parameters; an error is the caller's mistake.
func artifactListFilter(c *gin.Context) (*models.ArtifactFilter, error) {
	f := &models.ArtifactFilter{
		Search:    strings.TrimSpace(c.Query("search")),
		Types:     csvParam(c.Query("type")),
		Tags:      csvParam(c.Query("tag")),
		SortBy:    firstNonEmpty(c.Query("sort_by"), c.Query("sortBy")),
		SortOrder: firstNonEmpty(c.Query("sort_order"), c.Query("sortOrder")),
	}
	if len(f.Search) > 200 {
		return nil, errors.New("search is limited to 200 characters")
	}
	f.Repositories = csvParam(c.Query("repository"))
	if v := c.Query("repository_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return nil, errors.New("repository_id must be a UUID")
		}
		f.RepositoryID = &id
	}
	for _, s := range csvParam(firstNonEmpty(c.Query("compliance"), c.Query("complianceStatus"))) {
		if !complianceFilters[s] {
			return nil, fmt.Errorf("compliance must be one of compliant, review, non-compliant, pending (got %q)", s)
		}
		f.ComplianceStatus = append(f.ComplianceStatus, s)
	}
	if v := c.Query("vulnerabilities"); v != "" {
		if !vulnerabilityFilters[v] {
			return nil, fmt.Errorf("vulnerabilities must be one of critical, high, any, none, malware, failed, unscanned (got %q)", v)
		}
		f.Vulnerabilities = v
	}
	if v := c.Query("legal_hold"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, errors.New("legal_hold must be true or false")
		}
		f.LegalHold = &b
	}
	for name, dst := range map[string]**time.Time{"uploaded_after": &f.CreatedAfter, "uploaded_before": &f.CreatedBefore} {
		if v := c.Query(name); v != "" {
			t, err := parseDateParam(v)
			if err != nil {
				return nil, fmt.Errorf("%s must be an RFC 3339 time or YYYY-MM-DD", name)
			}
			*dst = &t
		}
	}
	if f.SortOrder != "" && f.SortOrder != "asc" && f.SortOrder != "desc" {
		return nil, errors.New("sort_order must be asc or desc")
	}

	f.Limit = defaultArtifactPageSize
	if v := c.Query("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, errors.New("limit must be a positive number")
		}
		if n > maxArtifactPageSize {
			n = maxArtifactPageSize
		}
		f.Limit = n
	}
	if v := c.Query("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, errors.New("offset must be zero or more")
		}
		f.Offset = n
	}
	return f, nil
}

// ListArtifacts handles GET /artifacts: one page of the tenant's artifacts
// with their latest scan, compliance audit and legal hold state.
// @Summary List artifacts
// @Tags Artifacts
// @Produce json
// @Param search query string false "Name, version, repository or tag contains"
// @Param type query string false "Artifact type(s), comma-separated"
// @Param repository_id query string false "Repository ID"
// @Param compliance query string false "compliant, review, non-compliant, pending"
// @Param vulnerabilities query string false "critical, high, any, none, malware, failed, unscanned"
// @Param legal_hold query bool false "Under an open legal hold"
// @Param sort_by query string false "name, version, type, repository, size, downloads, uploaded_at, critical"
// @Param sort_order query string false "asc or desc"
// @Param limit query int false "Page size, 1-200 (default 50)"
// @Param offset query int false "Offset"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /gin/artifacts [get]
func (h *ArtifactHandler) ListArtifacts(c *gin.Context) {
	tenantID, ok := artifactCallerTenant(c)
	if !ok {
		return
	}
	filter, err := artifactListFilter(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !excludeHiddenRepositories(c, filter) {
		return
	}
	artifacts, total, err := h.artifactService.ListByTenantContext(c.Request.Context(), tenantID, filter)
	if err != nil {
		if errors.Is(err, repository.ErrInvalidFilter) {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		respondInternal(c, err, "Failed to list artifacts")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"artifacts": artifacts,
		"total":     total,
		"limit":     filter.Limit,
		"offset":    filter.Offset,
	})
}

// ArtifactSummary handles GET /artifacts/summary: tenant-wide counts for the
// artifacts the same filters match.
func (h *ArtifactHandler) ArtifactSummary(c *gin.Context) {
	tenantID, ok := artifactCallerTenant(c)
	if !ok {
		return
	}
	filter, err := artifactListFilter(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !excludeHiddenRepositories(c, filter) {
		return
	}
	summary, err := h.artifactService.SummaryByTenant(c.Request.Context(), tenantID, filter)
	if err != nil {
		respondInternal(c, err, "Failed to summarise artifacts")
		return
	}
	c.JSON(http.StatusOK, summary)
}

// ExportArtifacts handles GET /artifacts/export: every artifact the filters
// match (up to ARTIFACT_EXPORT_MAX_ROWS, default 50000) as CSV, streamed.
func (h *ArtifactHandler) ExportArtifacts(c *gin.Context) {
	tenantID, ok := artifactCallerTenant(c)
	if !ok {
		return
	}
	filter, err := artifactListFilter(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !excludeHiddenRepositories(c, filter) {
		return
	}
	max := defaultExportMaxRows
	if n, err := strconv.Atoi(os.Getenv("ARTIFACT_EXPORT_MAX_ROWS")); err == nil && n > 0 {
		max = n
	}

	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="artifacts-%s.csv"`, time.Now().UTC().Format("20060102-150405")))
	c.Header("Cache-Control", "no-store")
	w := csv.NewWriter(c.Writer)
	_ = w.Write(artifactExportHeader)
	rows := 0
	err = h.artifactService.StreamByTenant(c.Request.Context(), tenantID, filter, max, func(a *models.Artifact) error {
		rows++
		if err := w.Write(artifactExportRow(a)); err != nil {
			return err
		}
		if rows%500 == 0 {
			w.Flush()
			return w.Error()
		}
		return nil
	})
	w.Flush()
	if err != nil {
		// The headers are sent, so the response cannot become an error: the
		// file ends with a marker row instead, and the cause is logged.
		_ = w.Write([]string{"# export stopped early because of a server error; the rows above are incomplete"})
		w.Flush()
		_ = c.Error(err)
		slog.ErrorContext(c.Request.Context(), "artifact export failed", "rows_written", rows, "error", err)
		return
	}
	if rows == max {
		_ = w.Write([]string{fmt.Sprintf("# truncated at %d rows (ARTIFACT_EXPORT_MAX_ROWS); narrow the filters", max)})
		w.Flush()
	}
}

var artifactExportHeader = []string{
	"name", "version", "type", "repository", "size_bytes", "checksum", "uploaded_by", "uploaded_at",
	"downloads", "license", "tags", "compliance_status", "scan_status", "scanned_at",
	"critical", "high", "medium", "low", "malware", "legal_hold",
}

func artifactExportRow(a *models.Artifact) []string {
	compliance := "pending"
	if a.Compliance != nil && a.Compliance.Status != "" {
		compliance = a.Compliance.Status
	}
	scan, scanned := "unscanned", ""
	var crit, high, med, low, mal string
	if v := a.Vulnerabilities; v != nil {
		scan, scanned = v.ScanStatus, v.ScannedAt.UTC().Format(time.RFC3339)
		crit, high, med, low, mal = strconv.Itoa(v.Critical), strconv.Itoa(v.High), strconv.Itoa(v.Medium), strconv.Itoa(v.Low), strconv.Itoa(v.Malware)
	}
	row := []string{
		a.Name, a.Version, a.Type, a.Repository, strconv.FormatInt(a.Size, 10), a.Checksum,
		deref(a.UploadedBy), a.UploadedAt.UTC().Format(time.RFC3339), strconv.Itoa(a.Downloads),
		deref(a.License), strings.Join(a.Tags, ";"), compliance, scan, scanned,
		crit, high, med, low, mal, a.LegalHold,
	}
	for i := range row {
		row[i] = csvSafe(row[i])
	}
	return row
}

// csvSafe stops a cell from being read as a formula by spreadsheet programs
// (CSV injection): artifact names and tags come from uploaders.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func artifactCallerTenant(c *gin.Context) (uuid.UUID, bool) {
	v, exists := c.Get("tenant_id")
	if !exists {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, false
	}
	id, ok := v.(uuid.UUID)
	if !ok {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Invalid tenant context"})
		return uuid.Nil, false
	}
	return id, true
}

func csvParam(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseDateParam(v string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02", v)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
