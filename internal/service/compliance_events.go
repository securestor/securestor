package service

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
)

// ComplianceEvent is a compliance decision for the audit trail: a legal hold
// placed or released, an erasure approved or executed, a retention rule
// changed or run. It is written to audit_logs (append-only, hash-chained per
// tenant) under event_type "compliance.<area>", where the compliance audit
// page and the evidence export read it.
type ComplianceEvent struct {
	TenantID     uuid.UUID
	ActorID      *uuid.UUID // nil for the system (a scheduled run)
	Area         string     // legal_hold, erasure, retention, policy
	Action       string     // e.g. "retention.rule_created"
	ResourceType string
	ResourceID   string
	Summary      string // one sentence a person can read
	Details      map[string]interface{}
	Failed       bool
	Error        string // a fixed message, never a raw error
	IPAddress    string
	UserAgent    string
}

// RecordCompliance writes a compliance event. A failure is logged and
// returned; the decision it records has already been made.
func (s *AuditLogService) RecordCompliance(ctx context.Context, e ComplianceEvent) error {
	if s == nil {
		return nil
	}
	meta := map[string]interface{}{"summary": e.Summary}
	if len(e.Details) > 0 {
		meta["details"] = e.Details
	}
	entry := &AuditLogEntry{
		TenantID:     e.TenantID.String(),
		EventType:    "compliance." + e.Area,
		ResourceType: e.ResourceType,
		ResourceID:   e.ResourceID,
		Action:       e.Action,
		IPAddress:    e.IPAddress,
		UserAgent:    e.UserAgent,
		Success:      !e.Failed,
		ErrorMessage: e.Error,
		Metadata:     meta,
	}
	if e.ActorID != nil {
		id := e.ActorID.String()
		entry.UserID = &id
	} else {
		meta["actor"] = "system"
	}
	if err := s.LogEvent(ctx, entry); err != nil {
		slog.ErrorContext(ctx, "compliance event not recorded", "action", e.Action, "resource_id", e.ResourceID, "error", err)
		return err
	}
	return nil
}
