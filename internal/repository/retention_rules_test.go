package repository

import (
	"testing"

	"github.com/google/uuid"
)

func TestLikePattern(t *testing.T) {
	for in, want := range map[string]string{
		"":            "",
		"app-*":       "app-%",
		"*.tar.gz":    "%.tar.gz",
		"100%_done*":  `100\%\_done%`,
		`back\slash`:  `back\\slash`,
		"  spaced*  ": "spaced%",
	} {
		if got := likePattern(in); got != want {
			t.Errorf("likePattern(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRetentionRuleValidate(t *testing.T) {
	days, keep, zero := 30, 5, 0
	ok := RetentionRuleInput{Name: "old", Mode: "report", MaxAgeDays: &days, MaxDeletionsPerRun: 500}
	if msg := ok.Validate(); msg != "" {
		t.Fatalf("valid rule refused: %s", msg)
	}
	for name, in := range map[string]RetentionRuleInput{
		"no name":      {Mode: "report", MaxAgeDays: &days, MaxDeletionsPerRun: 1},
		"bad mode":     {Name: "x", Mode: "purge", MaxAgeDays: &days, MaxDeletionsPerRun: 1},
		"no condition": {Name: "x", Mode: "report", MaxDeletionsPerRun: 1},
		"zero days":    {Name: "x", Mode: "report", MaxAgeDays: &zero, MaxDeletionsPerRun: 1},
		"zero keep":    {Name: "x", Mode: "report", KeepLatest: &zero, MaxDeletionsPerRun: 1},
		"no cap":       {Name: "x", Mode: "delete", KeepLatest: &keep},
	} {
		if in.Validate() == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestManifestIsOrderIndependent(t *testing.T) {
	a := ErasedArtifact{ID: uuid.New(), Name: "a", Version: "1", Checksum: "sha256:aa", Size: 1}
	b := ErasedArtifact{ID: uuid.New(), Name: "b", Version: "2", Checksum: "sha256:bb", Size: 2}
	if Manifest([]ErasedArtifact{a, b}) != Manifest([]ErasedArtifact{b, a}) {
		t.Fatal("manifest depends on order")
	}
	if Manifest([]ErasedArtifact{a}) == Manifest([]ErasedArtifact{a, b}) || len(Manifest(nil)) != 64 {
		t.Fatal("manifest does not reflect its content")
	}
}

func TestComplianceAuditFilterWhere(t *testing.T) {
	actor := uuid.New()
	where, args := ComplianceAuditFilter{Area: "erasure", ActorID: &actor, Outcome: "failure", Search: "50%"}.where(uuid.New())
	if len(args) != 4 || args[3] != `%50\%%` {
		t.Fatalf("args: %v", args)
	}
	for _, want := range []string{"al.tenant_id = $1", "= $2", "al.user_id = $3", "NOT al.success", "ILIKE $4"} {
		if !contains(where, want) {
			t.Errorf("where %q lacks %q", where, want)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
