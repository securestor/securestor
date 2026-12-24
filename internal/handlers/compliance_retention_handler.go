package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/repository"
)

// Retention rules: which artifact versions may be deleted, previewed before
// they apply, run daily by the scheduler or on demand, every run recorded.

type retentionRuleBody struct {
	Name               string   `json:"name"`
	Description        string   `json:"description"`
	Enabled            *bool    `json:"enabled"`
	Mode               string   `json:"mode"`
	RepositoryID       string   `json:"repository_id"`
	ArtifactTypes      []string `json:"artifact_types"`
	NamePattern        string   `json:"name_pattern"`
	MaxAgeDays         *int     `json:"max_age_days"`
	KeepLatest         *int     `json:"keep_latest"`
	ProtectReleased    *bool    `json:"protect_released"`
	ProtectPromoted    *bool    `json:"protect_promoted"`
	MaxDeletionsPerRun int      `json:"max_deletions_per_run"`
}

// input turns a body into a rule, with defaults; it answers 400 and returns
// false on a problem.
func (b retentionRuleBody) input(c *gin.Context) (repository.RetentionRuleInput, bool) {
	orTrue := func(v *bool) bool { return v == nil || *v }
	in := repository.RetentionRuleInput{
		Name: strings.TrimSpace(b.Name), Description: b.Description, Enabled: orTrue(b.Enabled), Mode: b.Mode,
		ArtifactTypes: b.ArtifactTypes, NamePattern: b.NamePattern, MaxAgeDays: b.MaxAgeDays, KeepLatest: b.KeepLatest,
		ProtectReleased: orTrue(b.ProtectReleased), ProtectPromoted: orTrue(b.ProtectPromoted), MaxDeletionsPerRun: b.MaxDeletionsPerRun,
	}
	if in.Mode == "" {
		in.Mode = "report"
	}
	if in.MaxDeletionsPerRun == 0 {
		in.MaxDeletionsPerRun = 500
	}
	if b.RepositoryID != "" {
		id, err := uuid.Parse(b.RepositoryID)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "repository_id is not a valid ID"})
			return in, false
		}
		in.RepositoryID = &id
	}
	if msg := in.Validate(); msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return in, false
	}
	return in, true
}

func ruleFromInput(in repository.RetentionRuleInput) repository.RetentionRule {
	return repository.RetentionRule{
		Name: in.Name, Enabled: in.Enabled, Mode: in.Mode, RepositoryID: in.RepositoryID, ArtifactTypes: in.ArtifactTypes,
		NamePattern: in.NamePattern, MaxAgeDays: in.MaxAgeDays, KeepLatest: in.KeepLatest,
		ProtectReleased: in.ProtectReleased, ProtectPromoted: in.ProtectPromoted, MaxDeletionsPerRun: in.MaxDeletionsPerRun,
	}
}

func retentionError(c *gin.Context, err error) bool {
	switch {
	case errors.Is(err, repository.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Retention rule not found"})
	case errors.Is(err, repository.ErrRetentionRuleExists):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	case errors.Is(err, repository.ErrRetentionScope):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	default:
		return false
	}
	return true
}

// describeRule says in words what a rule does, for the audit trail.
func describeRule(in repository.RetentionRuleInput) string {
	var when []string
	if in.MaxAgeDays != nil {
		when = append(when, fmt.Sprintf("older than %d days", *in.MaxAgeDays))
	}
	if in.KeepLatest != nil {
		when = append(when, fmt.Sprintf("beyond the newest %d versions", *in.KeepLatest))
	}
	verb := "reports"
	if in.Mode == "delete" {
		verb = "deletes"
	}
	return fmt.Sprintf("%s versions %s", verb, strings.Join(when, " and "))
}

// ListRetentionRules handles GET /compliance/retention/rules.
func (h *ComplianceHandler) ListRetentionRules(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	rules, err := h.retentionRules.ListRules(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "Failed to list retention rules")
		return
	}
	c.JSON(http.StatusOK, gin.H{"rules": rules})
}

// GetRetentionRule handles GET /compliance/retention/rules/:id.
func (h *ComplianceHandler) GetRetentionRule(c *gin.Context) {
	ruleID, ok := compliancePathID(c, "id", "Invalid rule ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	rule, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	c.JSON(http.StatusOK, gin.H{"rule": rule})
}

// CreateRetentionRule handles POST /compliance/retention/rules.
func (h *ComplianceHandler) CreateRetentionRule(c *gin.Context) {
	var body retentionRuleBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	in, ok := body.input(c)
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	id, err := h.retentionRules.CreateRule(c.Request.Context(), tenantID, userID, in)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to create the retention rule")
		return
	}
	h.recordCompliance(c, tenantID, userID, "retention", "retention.rule_created", "retention_rule", id.String(),
		fmt.Sprintf("Retention rule %q created: it %s.", in.Name, describeRule(in)), ruleDetails(in))
	h.respondRule(c, http.StatusCreated, tenantID, id)
}

// UpdateRetentionRule handles PUT /compliance/retention/rules/:id.
func (h *ComplianceHandler) UpdateRetentionRule(c *gin.Context) {
	ruleID, ok := compliancePathID(c, "id", "Invalid rule ID")
	if !ok {
		return
	}
	var body retentionRuleBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	in, ok := body.input(c)
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	before, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	err = h.retentionRules.UpdateRule(c.Request.Context(), tenantID, ruleID, userID, in)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to update the retention rule")
		return
	}
	details := ruleDetails(in)
	details["previous"] = map[string]interface{}{"mode": before.Mode, "enabled": before.Enabled,
		"max_age_days": before.MaxAgeDays, "keep_latest": before.KeepLatest, "repository_id": before.RepositoryID}
	summary := fmt.Sprintf("Retention rule %q changed: it %s.", in.Name, describeRule(in))
	if before.Mode != "delete" && in.Mode == "delete" {
		summary = fmt.Sprintf("Retention rule %q now deletes: it %s.", in.Name, describeRule(in))
	}
	h.recordCompliance(c, tenantID, userID, "retention", "retention.rule_updated", "retention_rule", ruleID.String(), summary, details)
	h.respondRule(c, http.StatusOK, tenantID, ruleID)
}

func ruleDetails(in repository.RetentionRuleInput) map[string]interface{} {
	return map[string]interface{}{
		"mode": in.Mode, "enabled": in.Enabled, "repository_id": in.RepositoryID, "artifact_types": in.ArtifactTypes,
		"name_pattern": in.NamePattern, "max_age_days": in.MaxAgeDays, "keep_latest": in.KeepLatest,
		"protect_released": in.ProtectReleased, "protect_promoted": in.ProtectPromoted, "max_deletions_per_run": in.MaxDeletionsPerRun,
	}
}

func (h *ComplianceHandler) respondRule(c *gin.Context, status int, tenantID, ruleID uuid.UUID) {
	rule, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	c.JSON(status, gin.H{"rule": rule})
}

// DeleteRetentionRule handles DELETE /compliance/retention/rules/:id. Its
// runs are kept.
func (h *ComplianceHandler) DeleteRetentionRule(c *gin.Context) {
	ruleID, ok := compliancePathID(c, "id", "Invalid rule ID")
	if !ok {
		return
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	rule, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	if err := h.retentionRules.DeleteRule(c.Request.Context(), tenantID, ruleID); err != nil {
		if !retentionError(c, err) {
			respondInternal(c, err, "Failed to delete the retention rule")
		}
		return
	}
	h.recordCompliance(c, tenantID, userID, "retention", "retention.rule_deleted", "retention_rule", ruleID.String(),
		fmt.Sprintf("Retention rule %q deleted.", rule.Name), map[string]interface{}{"name": rule.Name, "mode": rule.Mode})
	c.Status(http.StatusNoContent)
}

// PreviewRetentionRule handles POST /compliance/retention/rules/preview: what
// an unsaved rule would match now.
func (h *ComplianceHandler) PreviewRetentionRule(c *gin.Context) {
	var body retentionRuleBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		body.Name = "preview"
	}
	in, ok := body.input(c)
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	h.preview(c, tenantID, ruleFromInput(in))
}

// PreviewSavedRetentionRule handles POST /compliance/retention/rules/:id/preview.
func (h *ComplianceHandler) PreviewSavedRetentionRule(c *gin.Context) {
	ruleID, ok := compliancePathID(c, "id", "Invalid rule ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	rule, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	h.preview(c, tenantID, *rule)
}

func (h *ComplianceHandler) preview(c *gin.Context, tenantID uuid.UUID, rule repository.RetentionRule) {
	p, err := h.retention.Preview(c.Request.Context(), tenantID, rule)
	if err != nil {
		respondInternal(c, err, "Failed to preview the retention rule")
		return
	}
	c.JSON(http.StatusOK, gin.H{"preview": p})
}

// RunRetentionRule handles POST /compliance/retention/rules/:id/run: runs a
// rule now, in its mode. A delete-mode run asks for {"confirm": true}.
func (h *ComplianceHandler) RunRetentionRule(c *gin.Context) {
	ruleID, ok := compliancePathID(c, "id", "Invalid rule ID")
	if !ok {
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if c.Request.ContentLength != 0 {
		_ = c.ShouldBindJSON(&body)
	}
	tenantID, userID, ok := complianceActor(c)
	if !ok {
		return
	}
	rule, err := h.retentionRules.GetRule(c.Request.Context(), tenantID, ruleID)
	if retentionError(c, err) {
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention rule")
		return
	}
	if rule.Mode == "delete" && !body.Confirm {
		c.JSON(http.StatusPreconditionRequired, gin.H{"error": "This rule deletes artifacts. Preview it, then confirm the run.", "code": "confirm_required"})
		return
	}
	run, err := h.retention.Run(c.Request.Context(), tenantID, ruleID, "manual", &userID)
	if err != nil {
		if !retentionError(c, err) {
			respondInternal(c, err, "Failed to run the retention rule")
		}
		return
	}
	c.JSON(http.StatusOK, gin.H{"run": run})
}

// ListRetentionRuns handles GET /compliance/retention/runs (?rule_id=, ?limit=).
func (h *ComplianceHandler) ListRetentionRuns(c *gin.Context) {
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	var ruleID *uuid.UUID
	if v := c.Query("rule_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "rule_id is not a valid ID"})
			return
		}
		ruleID = &id
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	runs, err := h.retentionRules.ListRuns(c.Request.Context(), tenantID, ruleID, limit)
	if err != nil {
		respondInternal(c, err, "Failed to list retention runs")
		return
	}
	c.JSON(http.StatusOK, gin.H{"runs": runs})
}

// GetRetentionRun handles GET /compliance/retention/runs/:id: the run and
// what it did to each version.
func (h *ComplianceHandler) GetRetentionRun(c *gin.Context) {
	runID, ok := compliancePathID(c, "id", "Invalid run ID")
	if !ok {
		return
	}
	tenantID, ok := complianceTenant(c)
	if !ok {
		return
	}
	run, items, err := h.retentionRules.GetRun(c.Request.Context(), tenantID, runID, 1000)
	if errors.Is(err, repository.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Retention run not found"})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to read the retention run")
		return
	}
	c.JSON(http.StatusOK, gin.H{"run": run, "items": items})
}
