package api

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/promotion"
)

// promotionLink opens the gate a promotion waits at, with only its project shown.
func promotionLink(p *promotion.Promotion) string {
	const screen = "tab:lifecycles"
	link := screen + "?" + url.Values{"lifecycle": {p.Lifecycle}, "project": {p.Build.Name}, "stage": {p.Stage}}.Encode()
	if len(link) > 500 { // the most a notification keeps
		return screen
	}
	return link
}

// newPromotionEngine builds the promotion engine; the stages' approvers are
// told when a promotion waits for them.
func newPromotionEngine(db *sql.DB, pipelineHandler *handlers.PipelineHandler, sc *scanningStage) *promotion.Engine {
	// Build promotion: lifecycles, stages and their gates (the policy check
	// of every artifact of a build, with the stage's requirements)
	engine := promotion.NewEngine(promotion.NewStore(db), pipelineHandler.EvaluateWith)
	engine.OnPending = func(ctx context.Context, tenantID uuid.UUID, p *promotion.Promotion) {
		recipients, err := engine.Approvers(ctx, tenantID, p)
		if err != nil {
			slog.Warn("approvers of a promotion not found", "component", "promotion", "promotion_id", p.ID, "error", err)
			return
		}
		ev := notify.Event{
			TenantID: tenantID, Category: notify.CategoryPromotions, Severity: notify.SeverityMedium,
			Title:   fmt.Sprintf("%s #%s waits for your approval to enter %s", p.Build.Name, p.Build.Number, p.Stage),
			Message: fmt.Sprintf("Lifecycle %s needs %d approval(s) before the build enters %s.", p.Lifecycle, p.ApprovalsNeeded, p.Stage),
			Link:    promotionLink(p), ResourceType: "promotion", ResourceID: p.ID.String(), DedupeKey: "promotion:" + p.ID.String(),
		}
		if recipients == nil { // no approver group: the release managers
			sc.notifications.Publish(ev)
			return
		}
		for _, u := range recipients {
			u := u
			ev.UserID = &u
			sc.notifications.Publish(ev)
		}
	}
	return engine
}
