package api

import (
	"context"
	"database/sql"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/scheduler"
	"github.com/securestor/securestor/internal/service"
)

// complianceSchedulerConfig is the scheduler's timing: each retention rule
// still runs once a day, and scheduled erasures run close to their time.
func complianceSchedulerConfig() scheduler.SchedulerConfig {
	c := scheduler.DefaultSchedulerConfig()
	c.RetentionInterval = time.Hour
	c.ErasureInterval = 5 * time.Minute
	return c
}

// wireCompliance wires retention rules, erasure requests and the compliance
// audit trail into the compliance handler and scheduler. Deleted artifacts'
// stored content is removed once no row points at it; erasure certificates
// are signed with the audit checkpoint key.
func wireCompliance(db *sql.DB, p *platformStage, id *identityStage, auditLog *service.AuditLogService,
	signer *auditchain.Signer, chain *auditchain.Service, h *handlers.ComplianceHandler, sched *scheduler.ComplianceScheduler, remover *service.ContentRemover, notifications *notify.Service) {
	rules := repository.NewRetentionRuleRepository(db)
	engine := service.NewRetentionEngine(rules, auditLog, remover.Purge)
	engine.OnRun = func(_ context.Context, tenantID uuid.UUID, t repository.RunTotals) {
		if ev, ok := service.RetentionRunNotice(tenantID, t); ok {
			notifications.Publish(ev)
		}
	}
	erasure := &service.ErasureService{
		Repo: repository.NewErasureRepository(db), Audit: auditLog, Purge: remover.Purge, Notifier: id.notifier,
		Sign: signer.Sign, KeyID: signer.KeyID(),
	}
	remover.ErasureDone = erasure.ContentRemoved
	sched.SetJobs(engine, erasure)
	h.SetNotifier(id.notifier)
	h.SetComplianceDeps(handlers.ComplianceDeps{
		AuditLog: auditLog, Erasure: erasure, Rules: rules, Engine: engine,
		Trail: repository.NewComplianceAuditRepository(db), Chain: chain, Scheduler: sched,
	})
}
