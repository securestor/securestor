package handlers

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
)

// The compliance audit trail: compliance events from the tenant's audit log,
// which is append-only and hash-chained, so the trail can be verified.

// maxAuditExport bounds one export.
const maxAuditExport = 100000

// auditFilter reads the trail's filters from the query: area, action,
// actor_id, resource_id, outcome (success|failure), from, to (RFC 3339 or
// YYYY-MM-DD; "to" is exclusive, a date means the end of that day), q.
func auditFilter(c *gin.Context) (repository.ComplianceAuditFilter, bool) {
	f := repository.ComplianceAuditFilter{
		Area: c.Query("area"), Action: c.Query("action"), ResourceID: c.Query("resource_id"),
		Outcome: c.Query("outcome"), Search: c.Query("q"),
	}
	if f.Area != "" {
		known := false
		for _, a := range repository.ComplianceAreas {
			known = known || a == f.Area
		}
		if !known {
			c.JSON(http.StatusBadRequest, gin.H{"error": "area must be one of " + strings.Join(repository.ComplianceAreas, ", ")})
			return f, false
		}
	}
	if f.Outcome != "" && f.Outcome != "success" && f.Outcome != "failure" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "outcome must be success or failure"})
		return f, false
	}
	if v := c.Query("actor_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "actor_id is not a valid ID"})
			return f, false
		}
		f.ActorID = &id
	}
	for _, p := range []struct {
		name  string
		dst   *time.Time
		isEnd bool
	}{{"from", &f.From, false}, {"to", &f.To, true}} {
		v := c.Query(p.name)
		if v == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			d, derr := time.Parse("2006-01-02", v)
			if derr != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": p.name + " must be a date (YYYY-MM-DD) or an RFC 3339 time"})
				return f, false
			}
			t = d
			if p.isEnd {
				t = d.AddDate(0, 0, 1)
			}
		}
		*p.dst = t
	}
	f.Limit, _ = strconv.Atoi(c.Query("limit"))
	f.Offset, _ = strconv.Atoi(c.Query("offset"))
	return f, true
}

// GetComplianceAuditLogs handles GET /compliance/audit-logs.
func (h *ComplianceHandler) GetComplianceAuditLogs(c *gin.Context) {
	f, ok := auditFilter(c)
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	events, total, err := h.complianceAudit.List(c.Request.Context(), tenantID, f)
	if err != nil {
		respondInternal(c, err, "Failed to read the compliance audit trail")
		return
	}
	c.JSON(http.StatusOK, gin.H{"events": events, "total": total})
}

// GetComplianceAuditSummary handles GET /compliance/audit-logs/summary
// (?days=, default 30).
func (h *ComplianceHandler) GetComplianceAuditSummary(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(c.DefaultQuery("days", "30"))
	if days <= 0 || days > 3650 {
		days = 30
	}
	s, err := h.complianceAudit.Summary(c.Request.Context(), tenantID, time.Now().AddDate(0, 0, -days))
	if err != nil {
		respondInternal(c, err, "Failed to summarise the compliance audit trail")
		return
	}
	c.JSON(http.StatusOK, gin.H{"summary": s, "days": days, "areas": repository.ComplianceAreas})
}

// ExportComplianceAuditLogs handles GET /compliance/audit-logs/export
// (?format=csv|json, plus the list filters): the matching events, oldest
// first, as a download. The export itself is recorded in the trail.
func (h *ComplianceHandler) ExportComplianceAuditLogs(c *gin.Context) {
	f, ok := auditFilter(c)
	if !ok {
		return
	}
	format := c.DefaultQuery("format", "csv")
	if format != "csv" && format != "json" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format must be csv or json"})
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	name := fmt.Sprintf("compliance-audit-%s.%s", time.Now().UTC().Format("20060102-150405"), map[string]string{"csv": "csv", "json": "ndjson"}[format])
	c.Header("Content-Disposition", `attachment; filename="`+name+`"`)
	n := 0
	var err error
	if format == "csv" {
		c.Header("Content-Type", "text/csv; charset=utf-8")
		c.Status(http.StatusOK)
		w := csv.NewWriter(c.Writer)
		_ = w.Write([]string{"time", "seq", "area", "action", "outcome", "actor", "actor_id", "resource_type", "resource_id", "summary", "ip_address", "error", "details", "event_id"})
		err = h.complianceAudit.Each(ctx, tenantID, f, maxAuditExport, func(e repository.ComplianceAuditEvent) error {
			n++
			seq, actorID, outcome := "", "", "success"
			if e.Seq != nil {
				seq = strconv.FormatInt(*e.Seq, 10)
			}
			if e.ActorID != nil {
				actorID = e.ActorID.String()
			}
			if !e.Success {
				outcome = "failure"
			}
			return w.Write([]string{e.At.UTC().Format(time.RFC3339), seq, e.Area, e.Action, outcome, csvSafe(e.Actor), actorID,
				e.ResourceType, e.ResourceID, csvSafe(e.Summary), e.IPAddress, csvSafe(e.Error), csvSafe(string(e.Details)), e.ID.String()})
		})
		w.Flush()
	} else {
		c.Header("Content-Type", "application/x-ndjson")
		c.Status(http.StatusOK)
		enc := json.NewEncoder(c.Writer)
		err = h.complianceAudit.Each(ctx, tenantID, f, maxAuditExport, func(e repository.ComplianceAuditEvent) error {
			n++
			return enc.Encode(e)
		})
	}
	if err != nil {
		// Headers are sent; the truncated file is the signal. Log the cause.
		_ = c.Error(err)
		return
	}
	h.recordCompliance(c, tenantID, userID, "export", "export.audit_trail", "compliance_audit", tenantID.String(),
		fmt.Sprintf("Compliance audit trail exported (%d events, %s).", n, format),
		map[string]interface{}{"events": n, "format": format, "area": f.Area, "from": f.From, "to": f.To})
}

// VerifyComplianceAuditTrail handles GET /compliance/audit-logs/integrity:
// recomputes the tenant's audit log hash chain, which the compliance trail is
// part of, and checks its signed checkpoints.
func (h *ComplianceHandler) VerifyComplianceAuditTrail(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	if h.chain == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Audit log verification is not available on this server"})
		return
	}
	rep, err := h.chain.Verify(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to verify the audit trail")
		return
	}
	c.JSON(http.StatusOK, gin.H{"integrity": rep})
}
