package scanworkflow

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/models"
)

// ScanStateFunc reads an artifact's latest finished scan, with risk waivers
// applied (downloadgate.Gate.Assess).
type ScanStateFunc func(ctx context.Context, a *models.Artifact) (downloadgate.ScanState, error)

// Enforcer applies workflow gates. The gate that applies to an artifact is the
// one of the workflow that currently covers it (Resolver.Resolve), so a
// tightened gate takes effect at once; built-in workflows have no gates.
// Workflow gates add to the server-wide download gate (DOWNLOAD_GATE_*),
// which still applies.
type Enforcer struct {
	resolver *Resolver
	state    ScanStateFunc
	onBlock  func(downloadgate.BlockEvent)
	now      func() time.Time
}

// NewEnforcer creates an Enforcer.
func NewEnforcer(resolver *Resolver, state ScanStateFunc) *Enforcer {
	return &Enforcer{resolver: resolver, state: state, now: time.Now}
}

// OnBlock registers a callback for every refused download.
func (e *Enforcer) OnBlock(fn func(downloadgate.BlockEvent)) { e.onBlock = fn }

// Evaluate applies the gate of kind (GateDownload or GatePromotion) of the
// workflow covering a, without side effects.
func (e *Enforcer) Evaluate(ctx context.Context, a *models.Artifact, kind string) (GateVerdict, error) {
	res, err := e.resolver.Resolve(ctx, a.TenantID, SubjectOf(a))
	if err != nil {
		return GateVerdict{}, fmt.Errorf("choose scan workflow: %w", err)
	}
	return e.evaluateRule(ctx, a, kind, res.Workflow, res.Workflow.Gates.Rule(kind))
}

// EvaluateDefinition applies the gates of a draft definition to a, for dry runs.
func (e *Enforcer) EvaluateDefinition(ctx context.Context, a *models.Artifact, w Workflow) ([]GateVerdict, error) {
	var out []GateVerdict
	for _, kind := range []string{GateDownload, GatePromotion} {
		v, err := e.evaluateRule(ctx, a, kind, w, w.Gates.Rule(kind))
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (e *Enforcer) evaluateRule(ctx context.Context, a *models.Artifact, kind string, w Workflow, rule *GateRule) (GateVerdict, error) {
	if rule == nil {
		return GateVerdict{Kind: kind, WorkflowID: w.ID, WorkflowName: w.Name, Mode: GateOff, Passed: true}, nil
	}
	state, err := e.state(ctx, a)
	if err != nil {
		return GateVerdict{}, fmt.Errorf("read scan state: %w", err)
	}
	if status, _ := a.Metadata["status"].(string); status == "quarantined" {
		state.Quarantined = true
	}
	return rule.Evaluate(kind, w, state, e.now()), nil
}

// CheckDownload enforces the download gate. Its signature matches the
// download checks that downloadgate.Chain combines.
func (e *Enforcer) CheckDownload(ctx context.Context, a *models.Artifact) error {
	if e == nil || a == nil {
		return nil
	}
	v, err := e.Evaluate(ctx, a, GateDownload)
	if err != nil {
		return fmt.Errorf("failed to evaluate the workflow download gate: %w", err)
	}
	switch {
	case v.Blocked:
		slog.WarnContext(ctx, "workflow download gate blocked artifact", "artifact_id", a.ID, "workflow_id", v.WorkflowID, "reasons", v.Reasons)
		if e.onBlock != nil {
			e.onBlock(downloadgate.BlockEvent{
				TenantID: a.TenantID, ArtifactID: a.ID.String(), ArtifactName: a.Name,
				Version: a.Version, ArtifactType: a.Type, Reason: v.Summary(),
			})
		}
		return &downloadgate.BlockedError{Reason: v.Summary()}
	case !v.Passed:
		slog.WarnContext(ctx, "workflow download gate warning; artifact served because the gate only warns",
			"artifact_id", a.ID, "workflow_id", v.WorkflowID, "reasons", v.Reasons)
	}
	return nil
}
