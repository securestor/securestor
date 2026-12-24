package service

import (
	"testing"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/repository"
)

func TestRetentionRunNotice(t *testing.T) {
	for name, tc := range map[string]struct {
		run      repository.RunTotals
		severity string // "": nobody is told
	}{
		"deleted":         {repository.RunTotals{Trigger: "scheduled", Status: "completed", Deleted: 3}, notify.SeverityInfo},
		"some failed":     {repository.RunTotals{Trigger: "scheduled", Status: "completed", Deleted: 3, Failed: 1}, notify.SeverityMedium},
		"stopped":         {repository.RunTotals{Trigger: "scheduled", Status: "failed", Error: "x"}, notify.SeverityMedium},
		"nothing to do":   {repository.RunTotals{Trigger: "scheduled", Status: "completed", Matched: 2, Protected: 2}, ""},
		"started by hand": {repository.RunTotals{Trigger: "manual", Status: "completed", Deleted: 3}, ""},
	} {
		ev, ok := RetentionRunNotice(uuid.New(), tc.run)
		if ok != (tc.severity != "") || ev.Severity != tc.severity {
			t.Errorf("%s: %v %+v", name, ok, ev)
		}
	}
}
