package api

import (
	"strings"
	"testing"

	"github.com/securestor/securestor/internal/promotion"
)

func TestPromotionLink(t *testing.T) {
	p := &promotion.Promotion{Lifecycle: "standard", Stage: "qa", Build: promotion.BuildRef{Name: "org/pay & go"}}
	if got := promotionLink(p); got != "tab:lifecycles?lifecycle=standard&project=org%2Fpay+%26+go&stage=qa" {
		t.Fatal(got)
	}
	p.Build.Name = strings.Repeat("ü", 200)
	if got := promotionLink(p); got != "tab:lifecycles" {
		t.Fatalf("a link that would be cut off: %s", got)
	}
}
