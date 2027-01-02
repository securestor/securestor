package products

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/notify"
)

func TestSupportStep(t *testing.T) {
	for _, c := range []struct {
		left, step int
		due        bool
	}{{91, 0, false}, {90, 90, true}, {31, 90, true}, {30, 30, true}, {8, 30, true}, {7, 7, true}, {1, 7, true}, {0, 0, true}, {-7, 0, true}, {-8, 0, false}} {
		if step, due := supportStep(c.left); step != c.step || due != c.due {
			t.Errorf("%d days left: step %d, due %v; want %d, %v", c.left, step, due, c.step, c.due)
		}
	}
}

func TestSupportEndEvent(t *testing.T) {
	until := time.Date(2027, 4, 2, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		left            int
		title, severity string
	}{
		{90, "Support for Gateway 2.0 ends in 90 days", notify.SeverityInfo},
		{20, "Support for Gateway 2.0 ends in 20 days", notify.SeverityLow},
		{1, "Support for Gateway 2.0 ends tomorrow", notify.SeverityMedium},
		{0, "Support for Gateway 2.0 ends today", notify.SeverityMedium},
		{-3, "Support for Gateway 2.0 has ended", notify.SeverityMedium},
	} {
		step, _ := supportStep(c.left)
		ev := (&ending{tenant: uuid.New(), product: uuid.New(), name: "Gateway", until: until, left: c.left, step: step,
			releases: []endingRelease{{uuid.New(), "2.0"}}}).event()
		if ev.Title != c.title || ev.Severity != c.severity || !strings.Contains(ev.Message, "2 April 2027") {
			t.Errorf("%d days left: %+v", c.left, ev)
		}
	}
	many := &ending{name: "Gateway", until: until, left: 30, step: 30}
	for i := range 12 {
		many.releases = append(many.releases, endingRelease{uuid.New(), fmt.Sprint("1.", i)})
	}
	ev := many.event()
	if ev.Title != "Support for 12 versions of Gateway ends in 30 days" || !strings.Contains(ev.Message, "1.0, 1.1,") ||
		!strings.Contains(ev.Message, "1.9 and 2 more.") || strings.Contains(ev.Message, "1.10") {
		t.Errorf("%+v", ev)
	}
}
