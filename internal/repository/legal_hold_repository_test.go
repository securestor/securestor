package repository

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func TestLegalHoldChangesEmpty(t *testing.T) {
	review := time.Now()
	for _, tc := range []struct {
		ch    LegalHoldChanges
		empty bool
	}{
		{LegalHoldChanges{}, true},
		{LegalHoldChanges{Reason: "r"}, false},
		{LegalHoldChanges{ReviewDate: &review}, false},
		{LegalHoldChanges{ClearReviewDate: true}, false},
	} {
		if got := tc.ch.Empty(); got != tc.empty {
			t.Errorf("%+v: Empty() = %v", tc.ch, got)
		}
	}
}

// The database guards raise SQLSTATE LH001; callers treat it as a hold.
func TestIsLegalHoldViolation(t *testing.T) {
	if !IsLegalHoldViolation(&pq.Error{Code: "LH001"}) || !IsLegalHoldViolation(ErrUnderLegalHold) {
		t.Fatal("hold refusals not recognised")
	}
	if IsLegalHoldViolation(&pq.Error{Code: "23505"}) || IsLegalHoldViolation(errors.New("x")) || IsLegalHoldViolation(nil) {
		t.Fatal("other errors taken for a hold")
	}
}

func TestUniqueUUIDs(t *testing.T) {
	a, b := uuid.New(), uuid.New()
	if got := uniqueUUIDs([]uuid.UUID{a, b, a}); len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("uniqueUUIDs = %v", got)
	}
}
