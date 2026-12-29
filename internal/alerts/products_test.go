package alerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestExploitedAlertNamesProducts(t *testing.T) {
	ev := Event{Type: EventExploitedVulnerability, CVE: "CVE-2024-3094", ArtifactName: "fw", Version: "1", Source: "the EU list",
		Artifacts: []Artifact{{Name: "fw", Version: "1"}, {Name: "ui", Version: "2", Type: "npm"}}}
	released := []Product{{Name: "Gateway", Version: "2.0", Status: "released"}, {Name: "Gate\r\nway", Version: "1.0", Status: "withdrawn"}}
	planned := Product{Name: "Badge", Version: "3", Status: "planned"}
	for name, c := range map[string]struct {
		products    []Product
		where, text string
	}{
		"released": {released, "Gateway 2.0, Gate way 1.0 (withdrawn)", "Released products that contain it: Gateway 2.0, Gate way 1.0 (withdrawn)."},
		"both": {append([]Product{planned}, released...), "Gateway 2.0, Gate way 1.0 (withdrawn)",
			"contain it: Gateway 2.0, Gate way 1.0 (withdrawn). Planned releases that contain it: Badge 3."},
		"planned": {[]Product{planned}, "fw@1 and 1 more", "in no released product that is recorded in SecureStor. It can still be in one that is not recorded, so check where it was used. Planned releases that contain it: Badge 3."},
		"none":    {nil, "fw@1 and 1 more", "in no released product that is recorded in SecureStor."},
	} {
		ev.Products = c.products
		if got := EmailSubject(ev); got != "[SecureStor] URGENT: actively exploited CVE-2024-3094 in "+c.where {
			t.Errorf("%s: subject %q", name, got)
		}
		for _, text := range []string{PlainText(ev), SlackText(ev)} {
			if !strings.Contains(text, c.text) || !strings.Contains(text, "fw@1, ui@2 (npm)") {
				t.Errorf("%s: %q", name, text)
			}
		}
	}

	ev.Products = nil
	for i := range 12 {
		ev.Products = append(ev.Products, Product{Name: "P", Version: fmt.Sprint(i), Status: "released"})
	}
	if s := ProductsText(ev); !strings.HasSuffix(s, "P 9 and 2 more.") {
		t.Errorf("long list: %q", s)
	}
	if s := ExploitedIn(ev); s != "P 0, P 1, P 2 and 9 more" {
		t.Errorf("long title: %q", s)
	}
	var sent struct{ Products []Product }
	body, _ := json.Marshal(ev)
	if err := json.Unmarshal(body, &sent); err != nil || len(sent.Products) != 12 {
		t.Errorf("the webhook must have all of them: %s", body)
	}
}
