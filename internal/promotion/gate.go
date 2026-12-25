package promotion

import (
	"context"

	"github.com/google/uuid"
)

// Gate adds a feature's own checks to the gate of every stage, for example an
// organization's policies. An error means that the checks could not be made at
// all: the promotion does not happen, and a released build stays as it is.
type Gate func(ctx context.Context, in GateInput) ([]GateCheck, error)

// GateInput is a build at the gate of a stage.
type GateInput struct {
	TenantID                  uuid.UUID
	Project, Lifecycle, Stage string
	Artifacts                 []uuid.UUID // at least one, in a fixed order
	// Released: the build is already in the stage and is checked again. Only checks
	// that can fail matter then.
	Released bool
}

// GateCheck is a check that a Gate made.
type GateCheck struct {
	Check
	// Undecided: the check failed because nobody can tell, not because something is
	// wrong with the build. It stops a promotion, but puts no released build at risk.
	Undecided bool
}

func (e *Engine) gateChecks(ctx context.Context, in GateInput) ([]GateCheck, error) {
	var out []GateCheck
	if len(in.Artifacts) == 0 { // the build failed before its content mattered
		return nil, nil
	}
	for _, gate := range e.Gates {
		checks, err := gate(ctx, in)
		if err != nil {
			return nil, err
		}
		out = append(out, checks...)
	}
	return out, nil
}
