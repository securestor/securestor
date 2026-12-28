package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/repository"
)

// RetentionEngine evaluates retention rules. A preview changes nothing. A
// run in report mode records what the rule would delete; in delete mode it
// deletes each unprotected version in its own transaction (the database's
// legal hold guard has the last word), then removes the stored content no
// other version points at. Every run is recorded with what it did to each
// version and written to the compliance audit trail.
type RetentionEngine struct {
	Rules *repository.RetentionRuleRepository
	Audit *AuditLogService
	Purge repository.ContentPurger
	Now   func() time.Time
	OnRun func(ctx context.Context, tenantID uuid.UUID, t repository.RunTotals)
}

func NewRetentionEngine(rules *repository.RetentionRuleRepository, audit *AuditLogService, purge repository.ContentPurger) *RetentionEngine {
	return &RetentionEngine{Rules: rules, Audit: audit, Purge: purge, Now: time.Now}
}

// Preview is what a rule matches now.
type Preview struct {
	Matched       int                    `json:"matched"`
	WouldDelete   int                    `json:"would_delete"`
	BytesToFree   int64                  `json:"bytes_to_free"`
	Protected     map[string]int         `json:"protected"`
	NextRunDelete int                    `json:"next_run_would_delete"`
	Sample        []repository.Candidate `json:"sample"`
	Truncated     bool                   `json:"truncated"`
	Scope         *repository.RuleScope  `json:"scope"`
}

const previewSample = 200

// Preview evaluates a rule (saved or not) without changing anything.
func (e *RetentionEngine) Preview(ctx context.Context, tenantID uuid.UUID, r repository.RetentionRule) (*Preview, error) {
	cands, err := e.Rules.Candidates(ctx, tenantID, r, e.Now())
	if err != nil {
		return nil, err
	}
	scope, err := e.Rules.Scope(ctx, tenantID, r, e.Now())
	if err != nil {
		return nil, err
	}
	p := &Preview{Matched: len(cands), Protected: map[string]int{}, Sample: []repository.Candidate{}, Scope: scope}
	for _, c := range cands {
		if c.Protection != "" {
			p.Protected[c.Protection]++
			continue
		}
		p.WouldDelete++
		p.BytesToFree += c.Size
	}
	p.NextRunDelete = p.WouldDelete
	if r.MaxDeletionsPerRun > 0 && p.NextRunDelete > r.MaxDeletionsPerRun {
		p.NextRunDelete = r.MaxDeletionsPerRun
	}
	for _, c := range cands {
		if len(p.Sample) == previewSample {
			p.Truncated = true
			break
		}
		p.Sample = append(p.Sample, c)
	}
	return p, nil
}

// Run evaluates a saved rule now and records the run. by is nil for a
// scheduled run.
func (e *RetentionEngine) Run(ctx context.Context, tenantID uuid.UUID, ruleID uuid.UUID, trigger string, by *uuid.UUID) (*repository.RunTotals, error) {
	r, err := e.Rules.GetRule(ctx, tenantID, ruleID)
	if err != nil {
		return nil, err
	}
	runID, err := e.Rules.StartRun(ctx, tenantID, *r, trigger, by)
	if err != nil {
		return nil, err
	}
	t := repository.RunTotals{ID: runID, RuleID: &r.ID, RuleName: r.Name, Mode: r.Mode, Trigger: trigger, Status: "completed", StartedAt: e.Now()}
	items, runErr := e.evaluate(ctx, tenantID, *r, &t)
	if runErr != nil {
		t.Status = "failed"
		t.Error = "The run stopped early; see the server log."
		slog.ErrorContext(ctx, "retention run failed", "component", "retention", "tenant_id", tenantID, "rule_id", r.ID, "error", runErr)
	}
	if err := e.Rules.FinishRun(ctx, tenantID, runID, &r.ID, t, items); err != nil {
		return nil, fmt.Errorf("record run: %w", err)
	}
	e.record(ctx, tenantID, by, *r, t)
	if e.OnRun != nil {
		e.OnRun(ctx, tenantID, t)
	}
	return &t, nil
}

func (e *RetentionEngine) evaluate(ctx context.Context, tenantID uuid.UUID, r repository.RetentionRule, t *repository.RunTotals) ([]repository.RunItem, error) {
	cands, err := e.Rules.Candidates(ctx, tenantID, r, e.Now())
	if err != nil {
		return nil, err
	}
	t.Matched = len(cands)
	items := make([]repository.RunItem, 0, len(cands))
	item := func(c repository.Candidate, outcome, reason string) {
		repo := c.RepositoryID
		items = append(items, repository.RunItem{ArtifactID: c.ArtifactID, RepositoryID: &repo, Name: c.Name, Version: c.Version,
			Size: c.Size, Checksum: c.Checksum, Outcome: outcome, Reason: reason})
	}
	for _, c := range cands {
		if c.Protection != "" {
			t.Protected++
			item(c, "protected", repository.ProtectionLabel(c.Protection))
			continue
		}
		if r.Mode != "delete" {
			item(c, "would_delete", matchReason(r, c))
			continue
		}
		if t.Deleted+t.Failed >= r.MaxDeletionsPerRun {
			t.Deferred++
			item(c, "deferred", fmt.Sprintf("over the limit of %d deletions per run", r.MaxDeletionsPerRun))
			continue
		}
		if err := ctx.Err(); err != nil {
			return items, err
		}
		orphans, err := e.Rules.DeleteCandidate(ctx, tenantID, c)
		switch {
		case errors.Is(err, repository.ErrUnderLegalHold):
			t.Protected++
			item(c, "protected", repository.ProtectionLabel("legal_hold"))
			continue
		case errors.Is(err, repository.ErrReleased):
			t.Protected++
			item(c, "protected", repository.ProtectionLabel("release"))
			continue
		case errors.Is(err, repository.ErrNotFound):
			continue // deleted by someone else meanwhile
		case err != nil:
			t.Failed++
			item(c, "failed", "could not be deleted; see the server log")
			slog.ErrorContext(ctx, "retention delete failed", "component", "retention", "artifact_id", c.ArtifactID, "error", err)
			continue
		}
		t.Deleted++
		t.BytesFreed += c.Size
		reason := matchReason(r, c)
		if _, failed := repository.PurgeContent(ctx, e.Purge, orphans); failed > 0 {
			reason += "; stored content not removed yet"
		}
		item(c, "deleted", reason)
	}
	return items, nil
}

// matchReason says why a rule matched a version.
func matchReason(r repository.RetentionRule, c repository.Candidate) string {
	var parts []string
	if r.MaxAgeDays != nil {
		parts = append(parts, fmt.Sprintf("older than %d days", *r.MaxAgeDays))
	}
	if r.KeepLatest != nil {
		parts = append(parts, fmt.Sprintf("version %d by age; the newest %d are kept", c.Rank, *r.KeepLatest))
	}
	if len(parts) == 2 {
		return parts[0] + ", " + parts[1]
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return ""
}

func (e *RetentionEngine) record(ctx context.Context, tenantID uuid.UUID, by *uuid.UUID, r repository.RetentionRule, t repository.RunTotals) {
	var summary string
	if r.Mode == "delete" {
		summary = fmt.Sprintf("Retention rule %q deleted %d version(s) (%s); %d protected, %d deferred, %d failed.",
			r.Name, t.Deleted, humanBytes(t.BytesFreed), t.Protected, t.Deferred, t.Failed)
	} else {
		summary = fmt.Sprintf("Retention rule %q (report only) found %d version(s) it would delete; %d protected.",
			r.Name, t.Matched-t.Protected, t.Protected)
	}
	_ = e.Audit.RecordCompliance(ctx, ComplianceEvent{
		TenantID: tenantID, ActorID: by, Area: "retention", Action: "retention.run_" + t.Status,
		ResourceType: "retention_run", ResourceID: t.ID.String(), Summary: summary, Failed: t.Status == "failed", Error: t.Error,
		Details: map[string]interface{}{
			"rule_id": r.ID, "rule_name": r.Name, "mode": r.Mode, "trigger": t.Trigger, "matched": t.Matched,
			"deleted": t.Deleted, "bytes_freed": t.BytesFreed, "protected": t.Protected, "deferred": t.Deferred, "failed": t.Failed,
		},
	})
}

// RunDue runs every enabled rule that has not run in the last interval, each
// in its tenant's scope. It is the scheduled retention job.
func (e *RetentionEngine) RunDue(ctx context.Context, interval time.Duration) (runs int, errs []error) {
	due, err := e.Rules.DueRules(database.WithSystemScope(ctx), interval)
	if err != nil {
		return 0, []error{err}
	}
	for _, d := range due {
		if ctx.Err() != nil {
			break
		}
		if _, err := e.Run(database.WithTenantScope(ctx, d.TenantID), d.TenantID, d.RuleID, "scheduled", nil); err != nil {
			errs = append(errs, fmt.Errorf("rule %s: %w", d.RuleID, err))
			continue
		}
		runs++
	}
	return runs, errs
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
