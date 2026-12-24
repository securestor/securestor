package service

import (
	"fmt"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/repository"
)

// RetentionRunNotice is what administrators are told about a scheduled
// retention run: that it deleted versions, or that it did not work. A run
// started by hand shows its result to the person who started it.
func RetentionRunNotice(tenantID uuid.UUID, t repository.RunTotals) (notify.Event, bool) {
	if t.Trigger != "scheduled" {
		return notify.Event{}, false
	}
	ev := notify.Event{
		TenantID: tenantID, Category: notify.CategoryRetention, Link: "tab:data-retention",
		ResourceType: "retention_run", ResourceID: t.ID.String(), DedupeKey: "retention:" + t.ID.String(),
	}
	switch {
	case t.Status == "failed" || t.Failed > 0:
		ev.Severity = notify.SeverityMedium
		ev.Title = fmt.Sprintf("Retention rule %q had problems", t.RuleName)
	case t.Deleted > 0:
		ev.Severity = notify.SeverityInfo
		ev.Title = fmt.Sprintf("Retention rule %q deleted %d version(s)", t.RuleName, t.Deleted)
	default:
		return notify.Event{}, false
	}
	ev.Message = fmt.Sprintf("%d deleted (%s), %d protected, %d left for the next run, %d failed.",
		t.Deleted, humanBytes(t.BytesFreed), t.Protected, t.Deferred, t.Failed)
	if t.Error != "" {
		ev.Message += " " + t.Error
	}
	return ev, true
}
