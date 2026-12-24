package handlers

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAuditPeriod(t *testing.T) {
	for query, want := range map[string]struct{ from, to, ok bool }{
		"":                                {false, false, true},
		"start_time=2026-01-01T00:00:00Z": {true, false, true},
		"start_date=2026-01-01T00:00:00Z&end_time=2026-02-01T00:00:00.000Z": {true, true, true},
		"end_time=yesterday": {false, false, false},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest("GET", "/x?"+query, nil)
		from, to, ok := auditPeriod(c)
		if ok != want.ok || !from.IsZero() != want.from || !to.IsZero() != want.to {
			t.Errorf("%q: %v %v %v", query, from, to, ok)
		}
	}
}
