package repository

import (
	"errors"

	"github.com/lib/pq"
)

// ErrReleased is returned when content of a product release would be deleted or
// replaced while the release has to stay available. The error in the chain is a
// *ReleaseProtectedError, which names the release.
var ErrReleased = errors.New("part of a product release")

// ReleaseProtectedError says which release protects the content, and until when.
// Its text is meant for the caller.
type ReleaseProtectedError struct {
	Release string // product and version
	Until   string // YYYY-MM-DD
}

func (e *ReleaseProtectedError) Error() string {
	return "This is part of the product release " + e.Release + ", which has to stay available until " + e.Until +
		". An administrator can lift the protection on the release's page."
}

// Is makes errors.Is(err, ErrReleased) hold.
func (e *ReleaseProtectedError) Is(target error) bool { return target == ErrReleased }

// ReleaseViolation returns the *ReleaseProtectedError in err, or nil if a product
// release is not the reason. The guard triggers raise SQLSTATE RP001.
func ReleaseViolation(err error) error {
	var known *ReleaseProtectedError
	if errors.As(err, &known) {
		return known
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) && pqErr.Code == "RP001" {
		return &ReleaseProtectedError{Release: pqErr.Detail, Until: pqErr.Hint}
	}
	return nil
}
