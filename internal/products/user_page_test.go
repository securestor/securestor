package products

import (
	"strings"
	"testing"
)

func TestUserPageHTML(t *testing.T) {
	p := UserPage{Product: "Gateway <script>alert(1)</script>", Version: "2.0", SupportUntil: "2031-06-30", Manufacturer: "ACME",
		SecurityContact: "mailto:psirt@example.com", UserInformation: UserInformation{
			Risks: "</dd><img src=x onerror=alert(1)>\nSecond line", SBOMLocation: "javascript:alert(1)",
			DeclarationURL: `https://example.com/doc?a=1&b="x"`, Website: "https://example.com"}}
	for lang, want := range map[string][]string{
		"en": {`<html lang="en">`, "Security updates until", "30 June 2031", "Software bill of materials"},
		"da": {`<html lang="da">`, "Sikkerhedsopdateringer indtil", "30. juni 2031", "Softwarestykliste"},
		"xx": {`<html lang="en">`},
	} {
		raw, err := p.HTML(lang)
		if err != nil {
			t.Fatal(err)
		}
		page := string(raw)
		for _, part := range append(want, "&lt;script&gt;", "onerror=alert(1)&gt;\nSecond line", `href="mailto:psirt@example.com"`, `href="https://example.com"`) {
			if !strings.Contains(page, part) {
				t.Errorf("%s: no %q in\n%s", lang, part, page)
			}
		}
		for _, part := range []string{"<script", "<img", `href="javascript`, "Instructions</h2>", "Vejledning</h2>", "ZgotmplZ"} {
			if strings.Contains(page, part) {
				t.Errorf("%s: %q in\n%s", lang, part, page)
			}
		}
	}
	// Every heading is translated
	for lang := range pageLanguages {
		full := UserPage{"Gateway", "2.0", "2026-06-30", "2031-06-30", "ACME", "Street 1", "psirt@example.com", "routing", UserInformation{
			"a@example.com", "https://example.com", "https://example.com/cvd", "GW-1", "f", "e", "p", "r", "https://example.com/doc", "k",
			"https://example.com/manual", "s", "d", "u", "x", "o", "i", "on request"}}
		raw, err := full.HTML(lang)
		if err != nil || strings.Contains(string(raw), "<h2></h2>") || strings.Count(string(raw), "<h2>") != 9 || strings.Count(string(raw), "<dd>") != 26 ||
			strings.Count(string(raw), "<dt>") != 24 {
			t.Errorf("%s: %v %d sections, %d texts, %d labels", lang, err, strings.Count(string(raw), "<h2>"), strings.Count(string(raw), "<dd>"), strings.Count(string(raw), "<dt>"))
		}
	}
}
