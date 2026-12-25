package api

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/promotion"
)

// promotionLink opens the approver's list with only the promotion's project shown.
func promotionLink(p *promotion.Promotion) string {
	const screen = "tab:lifecycles?view=approvals"
	link := screen + "&" + url.Values{"q": {p.Build.Name}}.Encode()
	if len(link) > 500 { // the most a notification keeps
		return screen
	}
	return link
}

// newPromotionEngine builds the promotion engine; the stages' approvers are
// told when a promotion waits for them.
func newPromotionEngine(db *sql.DB, pipelineHandler *handlers.PipelineHandler, sc *scanningStage, signer *auditchain.Signer, earlier []ed25519.PublicKey) *promotion.Engine {
	// Build promotion: lifecycles, stages and their gates (the policy check
	// of every artifact of a build, with the stage's requirements)
	engine := promotion.NewEngine(promotion.NewStore(db), pipelineHandler.EvaluateWith)
	engine.Signer, engine.EarlierKeys = signer, earlier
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
	engine.OnAtRisk = func(ctx context.Context, tenantID uuid.UUID, list []promotion.AtRisk) {
		owners := func(r promotion.AtRisk) []uuid.UUID {
			users, err := engine.Owners(ctx, tenantID, r)
			if err != nil {
				slog.Warn("owners of a build at risk not found; telling the release managers", "component", "promotion", "build_id", r.Build.ID, "error", err)
			}
			return users
		}
		for _, ev := range atRiskEvents(tenantID, list, owners, time.Now()) {
			sc.notifications.Publish(ev)
		}
	}
	return engine
}

// atRiskEvents tells each owner once, however many of their builds a new
// vulnerability puts at risk and however many stages those builds are in.
func atRiskEvents(tenantID uuid.UUID, list []promotion.AtRisk, owners func(promotion.AtRisk) []uuid.UUID, now time.Time) []notify.Event {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Build.Name != b.Build.Name {
			return a.Build.Name < b.Build.Name
		}
		return a.Build.Number+a.Stage < b.Build.Number+b.Stage
	})
	byUser := map[uuid.UUID][]promotion.AtRisk{} // uuid.Nil: the category's audience
	var order []uuid.UUID
	for _, r := range list {
		users := owners(r)
		if len(users) == 0 {
			users = []uuid.UUID{uuid.Nil}
		}
		for _, u := range users {
			if byUser[u] == nil {
				order = append(order, u)
			}
			byUser[u] = append(byUser[u], r)
		}
	}
	var out []notify.Event
	for _, u := range order {
		mine := byUser[u]
		builds := map[uuid.UUID]bool{}
		var lines []string
		for _, r := range mine {
			builds[r.Build.ID] = true
			if len(lines) == 20 {
				lines = append(lines, "…")
			}
			if len(lines) < 20 {
				line := fmt.Sprintf("%s #%s in %s", r.Build.Name, r.Build.Number, r.Stage)
				if len(r.Problems) > 0 {
					line += ": " + r.Problems[0].Detail
				}
				lines = append(lines, line)
			}
		}
		ev := notify.Event{TenantID: tenantID, Category: notify.CategoryReleases, Severity: notify.SeverityHigh,
			Message: "The build stays where it is. Release a fixed build, or roll back.\n" + strings.Join(lines, "\n"),
			Link:    "tab:lifecycles?status=at_risk", ResourceType: "build", ResourceID: mine[0].Build.ID.String(),
			DedupeKey: fmt.Sprintf("at-risk:%s:%d", mine[0].Build.ID, now.Unix())}
		if len(builds) == 1 {
			ev.Title = fmt.Sprintf("%s #%s no longer passes the policy of %s", mine[0].Build.Name, mine[0].Build.Number, mine[len(mine)-1].Stage)
		} else {
			ev.Title = fmt.Sprintf("%d builds no longer pass the policy of their stage", len(builds))
		}
		if u != uuid.Nil {
			u := u
			ev.UserID = &u
		}
		out = append(out, ev)
	}
	return out
}
