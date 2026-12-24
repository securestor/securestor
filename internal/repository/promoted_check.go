package repository

import (
	"errors"

	"github.com/lib/pq"
)

// ErrPromoted is returned when an upload would replace the content of an
// artifact that belongs to a build in a lifecycle stage. What was tested and
// approved must be what is served.
var ErrPromoted = errors.New("the artifact belongs to a promoted build")

// IsPromotedViolation reports whether the database refused to replace the
// content of a promoted artifact. The guard trigger raises SQLSTATE PB001.
func IsPromotedViolation(err error) bool {
	if errors.Is(err, ErrPromoted) {
		return true
	}
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "PB001"
}
