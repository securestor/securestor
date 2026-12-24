package service

import (
	"testing"

	"github.com/securestor/securestor/internal/repository"
)

func TestMatchReason(t *testing.T) {
	days, keep := 90, 3
	r := repository.RetentionRule{MaxAgeDays: &days, KeepLatest: &keep}
	if got := matchReason(r, repository.Candidate{Rank: 5}); got != "older than 90 days, version 5 by age; the newest 3 are kept" {
		t.Fatalf("matchReason = %q", got)
	}
	if got := matchReason(repository.RetentionRule{MaxAgeDays: &days}, repository.Candidate{}); got != "older than 90 days" {
		t.Fatalf("matchReason = %q", got)
	}
}

func TestHumanBytes(t *testing.T) {
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 5 << 20: "5.0 MiB", 3 << 30: "3.0 GiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
