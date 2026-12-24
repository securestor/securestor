package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

// ErasureService runs erasure requests: the request's transaction (see
// repository.ErasureRepository.Execute), then removal of the stored content,
// a signed certificate, the audit trail and a notice to the requester. The
// API and the scheduler (for scheduled requests) share it.
type ErasureService struct {
	Repo     *repository.ErasureRepository
	Audit    *AuditLogService
	Purge    repository.ContentPurger
	Notifier *Notifier
	// Sign signs a certificate body; nil leaves certificates unsigned.
	Sign  func(body []byte) []byte
	KeyID string
}

// Actor is who acts on a request, and from where.
type Actor struct {
	UserID    uuid.UUID
	IP        string
	UserAgent string
}

// failureMessage is what people see when a run fails; the cause is logged.
func failureMessage(err error) string {
	switch {
	case errors.Is(err, repository.ErrUnderLegalHold):
		return "Part of the scope is under a legal hold. Nothing was erased; run the request again once the hold is released."
	case errors.Is(err, repository.ErrErasureScope), errors.Is(err, repository.ErrErasureTarget):
		return "The request has nothing to erase: what it names no longer exists."
	default:
		return "The erasure could not complete and was rolled back. Nothing was erased; it can be run again."
	}
}

// Execute runs a request now.
func (s *ErasureService) Execute(ctx context.Context, tenantID, requestID uuid.UUID, a Actor) (*models.ErasureRequest, error) {
	// Recorded once the request is claimed: a refused run never started.
	out, err := s.Repo.Execute(ctx, tenantID, requestID, a.UserID, func() {
		s.trail(ctx, tenantID, requestID, "execution_started", a, nil)
	})
	if err != nil {
		if errors.Is(err, repository.ErrErasureNotExecutable) {
			return nil, err
		}
		msg := failureMessage(err)
		slog.ErrorContext(ctx, "erasure failed", "component", "erasure", "tenant_id", tenantID, "request_id", requestID, "error", err)
		if markErr := s.Repo.MarkFailed(ctx, tenantID, requestID, msg); markErr != nil {
			slog.ErrorContext(ctx, "erasure failure not recorded", "request_id", requestID, "error", markErr)
		}
		s.trail(ctx, tenantID, requestID, "execution_failed", a, map[string]interface{}{"error": msg})
		s.event(ctx, tenantID, a, "erasure.execution_failed", requestID, "An erasure run failed and was rolled back: "+msg, nil, msg)
		s.notifyAuthor(ctx, tenantID, requestID, "Erasure request failed", msg)
		return nil, err
	}

	// The rows are gone; now the bytes no other version points at.
	if len(out.Content) > 0 {
		removed, failed := repository.PurgeContent(ctx, s.Purge, out.Content)
		if s.Purge == nil {
			failed = len(out.Content)
		}
		if err := s.Repo.MarkPurged(ctx, tenantID, requestID); err != nil {
			slog.ErrorContext(ctx, "erasure purge not recorded", "request_id", requestID, "error", err)
		}
		s.trail(ctx, tenantID, requestID, "content_purged", a, map[string]interface{}{"removed": removed, "failed": failed})
	}
	for _, art := range out.Artifacts {
		s.trail(ctx, tenantID, requestID, "artifact_deleted", a, map[string]interface{}{
			"artifact_id": art.ID, "name": art.Name, "version": art.Version, "checksum": art.Checksum, "size": art.Size})
	}
	if len(out.PersonalData) > 0 {
		s.trail(ctx, tenantID, requestID, "personal_data_erased", a, map[string]interface{}{"erased": out.PersonalData})
	}
	s.trail(ctx, tenantID, requestID, "execution_completed", a, map[string]interface{}{
		"artifacts": len(out.Artifacts), "bytes": out.Bytes, "manifest_sha256": out.ManifestSHA256, "duration_ms": out.DurationMs})

	req, err := s.Repo.Get(ctx, tenantID, requestID)
	if err != nil {
		return nil, err
	}
	if certID, err := s.certify(ctx, tenantID, a, req, out); err != nil {
		slog.ErrorContext(ctx, "erasure certificate not issued", "request_id", requestID, "error", err)
	} else {
		req.CertificateID = &certID
		s.trail(ctx, tenantID, requestID, "certificate_issued", a, map[string]interface{}{"certificate_id": certID})
	}

	summary := fmt.Sprintf("Erasure request executed: %d artifact(s), %s erased", len(out.Artifacts), humanBytes(out.Bytes))
	if len(out.PersonalData) > 0 {
		summary += fmt.Sprintf(", and the personal data of account %s", req.UserName)
	}
	s.event(ctx, tenantID, a, "erasure.executed", requestID, summary+".", map[string]interface{}{
		"scope": out.ScopeType, "artifacts": len(out.Artifacts), "bytes": out.Bytes, "manifest_sha256": out.ManifestSHA256,
		"personal_data_erased": out.PersonalData, "certificate_id": req.CertificateID,
	}, "")
	s.notifyAuthor(ctx, tenantID, requestID, "Erasure request completed", summary+". The certificate is on the request.")
	return req, nil
}

// ContentRemoved records that the last stored content of a request, which could
// not be removed during the run, is gone. The certificate stays as issued.
func (s *ErasureService) ContentRemoved(ctx context.Context, tenantID, requestID uuid.UUID) {
	req, err := s.Repo.Get(ctx, tenantID, requestID)
	if err != nil {
		slog.ErrorContext(ctx, "erasure purge not recorded", "request_id", requestID, "error", err)
		return
	}
	if req.Approval != nil && req.Approval.By.ID != uuid.Nil {
		// As for scheduled runs, on behalf of who approved the request
		s.trail(ctx, tenantID, requestID, "content_purged", Actor{UserID: req.Approval.By.ID, UserAgent: "scheduler"},
			map[string]interface{}{"failed": 0, "completed_later": true})
	}
	_ = s.Audit.RecordCompliance(ctx, ComplianceEvent{
		TenantID: tenantID, Area: "erasure", Action: "erasure.content_removed", ResourceType: "erasure_request", ResourceID: requestID.String(),
		Summary:   "The remaining stored content of an erasure request was removed, including copies on replication nodes.",
		UserAgent: "scheduler",
	})
}

func (s *ErasureService) certify(ctx context.Context, tenantID uuid.UUID, a Actor, req *models.ErasureRequest, out *repository.ErasureOutcome) (uuid.UUID, error) {
	approver := ""
	if req.Approval != nil {
		approver = req.Approval.By.Name
	}
	content := "removed"
	switch {
	case len(out.Content) == 0:
		content = "no separate stored content"
	case req.ContentPurgeFailed > 0 || req.ContentPurgedAt == nil:
		content = "removal pending for some objects"
	}
	executed := time.Now().UTC()
	if req.ExecutedAt != nil {
		executed = req.ExecutedAt.UTC()
	}
	body := repository.CertificateBody{
		CertificateVersion: 1, RequestID: req.RequestID, TenantID: tenantID, RequestType: req.RequestType,
		Scope: req.ScopeType, DataSubject: out.SubjectRef, ApprovedBy: approver, ExecutedAt: executed,
		ArtifactsErased: len(out.Artifacts), BytesErased: out.Bytes, ManifestSHA256: out.ManifestSHA256,
		Artifacts: out.Artifacts, PersonalData: out.PersonalData,
		RetainedRecords: "Audit and compliance records are retained under GDPR Art. 17(3)(b) and (e); an erased account is anonymised wherever they are shown or exported.",
		ContentRemoval:  content, VerifiedAbsent: true,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return uuid.Nil, err
	}
	sig := ""
	if s.Sign != nil {
		sig = base64.StdEncoding.EncodeToString(s.Sign(raw))
	}
	return s.Repo.IssueCertificate(ctx, tenantID, req.RequestID, a.UserID, raw, body, sig, s.KeyID)
}

// RunDue runs scheduled requests whose time has come, each in its tenant's
// scope and on behalf of the person who approved it.
func (s *ErasureService) RunDue(ctx context.Context) (runs int, errs []error) {
	due, err := s.Repo.DueScheduled(database.WithSystemScope(ctx))
	if err != nil {
		return 0, []error{err}
	}
	for _, d := range due {
		if ctx.Err() != nil {
			break
		}
		tctx := database.WithTenantScope(ctx, d.TenantID)
		if _, err := s.Execute(tctx, d.TenantID, d.RequestID, Actor{UserID: d.ApproverID, IP: "", UserAgent: "scheduler"}); err != nil {
			errs = append(errs, fmt.Errorf("request %s: %w", d.RequestID, err))
			continue
		}
		runs++
	}
	return runs, errs
}

// trail appends to the request's own audit trail.
func (s *ErasureService) trail(ctx context.Context, tenantID, requestID uuid.UUID, action string, a Actor, details map[string]interface{}) {
	raw, _ := json.Marshal(details)
	if err := s.Repo.Audit(ctx, tenantID, requestID, action, a.UserID, a.IP, a.UserAgent, raw); err != nil {
		slog.ErrorContext(ctx, "erasure audit failed", "action", action, "request_id", requestID, "error", err)
	}
}

// event writes to the compliance audit trail.
func (s *ErasureService) event(ctx context.Context, tenantID uuid.UUID, a Actor, action string, requestID uuid.UUID, summary string, details map[string]interface{}, failure string) {
	actor := a.UserID
	_ = s.Audit.RecordCompliance(ctx, ComplianceEvent{
		TenantID: tenantID, ActorID: &actor, Area: "erasure", Action: action, ResourceType: "erasure_request",
		ResourceID: requestID.String(), Summary: summary, Details: details, Failed: failure != "", Error: failure,
		IPAddress: a.IP, UserAgent: a.UserAgent,
	})
}

func (s *ErasureService) notifyAuthor(ctx context.Context, tenantID, requestID uuid.UUID, subject, body string) {
	if s.Notifier == nil {
		return
	}
	req, err := s.Repo.Get(ctx, tenantID, requestID)
	if err != nil || req.CreatedBy == nil {
		return
	}
	s.Notifier.Compliance(ctx, req.CreatedBy.ID, subject, body)
}
