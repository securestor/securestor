package scanner

import (
	"slices"
	"testing"
)

func TestParseBanditOutput(t *testing.T) {
	const doc = "https://example.org/bandit/B101"
	const cwe = "https://cwe.mitre.org/data/definitions/703.html"

	for _, tt := range []struct {
		name     string
		finding  string
		wantID   string
		wantRefs []string
	}{
		{
			name:     "both links",
			finding:  `{"test_id":"B101","more_info":"` + doc + `","issue_cwe":{"id":703,"link":"` + cwe + `"}}`,
			wantID:   "B101-CWE-703",
			wantRefs: []string{doc, cwe},
		},
		{
			name:     "missing CWE",
			finding:  `{"test_id":"B101","more_info":"` + doc + `"}`,
			wantID:   "B101",
			wantRefs: []string{doc},
		},
		{
			name:     "empty CWE link",
			finding:  `{"test_id":"B101","more_info":"` + doc + `","issue_cwe":{"id":703,"link":""}}`,
			wantID:   "B101-CWE-703",
			wantRefs: []string{doc},
		},
		{
			name:     "missing documentation",
			finding:  `{"test_id":"B101","issue_cwe":{"id":703,"link":"` + cwe + `"}}`,
			wantID:   "B101-CWE-703",
			wantRefs: []string{cwe},
		},
		{
			name:     "no links",
			finding:  `{"test_id":"B101"}`,
			wantID:   "B101",
			wantRefs: []string{},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewBanditScanner().parseBanditOutput([]byte(`{"results":[` + tt.finding + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1", len(got))
			}
			if got[0].ID != tt.wantID {
				t.Errorf("ID = %q, want %q", got[0].ID, tt.wantID)
			}
			if !slices.Equal(got[0].References, tt.wantRefs) {
				t.Errorf("References = %q, want %q", got[0].References, tt.wantRefs)
			}
		})
	}
}

func TestParseBanditOutputInvalidJSON(t *testing.T) {
	if _, err := NewBanditScanner().parseBanditOutput([]byte(`{"results":[`)); err == nil {
		t.Fatal("expected an error for malformed Bandit JSON")
	}
}
