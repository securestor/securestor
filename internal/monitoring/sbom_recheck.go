package monitoring

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/scanner"
)

const (
	sbomRecheckEvery   = 10 * time.Minute // how often to look for new data and new scans
	sbomRecheckBatch   = 1000
	sbomRecheckTimeout = 10 * time.Minute // for one SBOM; the first may wait for the data's download
	sbomRecheckRetry   = time.Hour
	// So many failures in a row are not the SBOMs' fault: stop, and try later.
	sbomRecheckMaxFailures = 5
)

// SBOMRechecker matches an artifact's stored SBOM against the vulnerability data
// built at built, and returns how many findings are new.
type SBOMRechecker func(ctx context.Context, artifactID uuid.UUID, built time.Time) (int, error)

// SBOMScreener matches the SBOMs of many artifacts at once, records those without
// news as checked, and returns the others.
type SBOMScreener func(ctx context.Context, artifactIDs []uuid.UUID, built time.Time) []uuid.UUID

func (m *Monitor) sbomCycle(ctx context.Context) {
	if _, err := m.RecheckSBOMs(ctx); err != nil && ctx.Err() == nil {
		slog.ErrorContext(ctx, "sbom re-check failed", "component", "monitoring", "error", err)
	}
}

// RecheckSBOMs checks every SBOM that is due and returns how many it checked:
// many at once, and then those with news one after the other. Files are not read, so this finds vulnerabilities
// published after an artifact was scanned long before the next full scan.
func (m *Monitor) RecheckSBOMs(ctx context.Context) (int, error) {
	built, ok := m.built()
	if !ok {
		return 0, nil // no vulnerability data yet
	}
	at := m.now()
	checked, failed, found, inARow, notAllowed := 0, 0, 0, 0, 0
	seen := map[uuid.UUID]bool{} // each one once per run, whatever comes of it
	var stop error
	for stop == nil {
		ids, err := m.store.DueSBOMChecks(ctx, built, at.Add(-sbomRecheckRetry), sbomRecheckBatch)
		if err != nil {
			stop = err
			break
		}
		if len(ids) == 0 {
			break
		}
		ids = slices.DeleteFunc(ids, func(id uuid.UUID) bool { return seen[id] })
		if len(ids) == 0 {
			break
		}
		for _, id := range ids {
			seen[id] = true
		}
		if m.screen != nil && len(ids) > 1 {
			rest := m.screen(ctx, ids, built)
			checked += len(ids) - len(rest)
			ids = rest
		}
		for _, id := range ids {
			if stop = ctx.Err(); stop != nil {
				break
			}
			one, cancel := context.WithTimeout(ctx, sbomRecheckTimeout)
			n, err := m.recheck(one, id, built)
			cancel()
			if errors.Is(err, scanner.ErrMatchNotAllowed) {
				failed++
				notAllowed++ // says nothing about the next one
				continue
			}
			if err != nil {
				failed++
				inARow++
				slog.WarnContext(ctx, "sbom could not be checked", "component", "monitoring", "artifact_id", id, "error", err)
				if inARow >= sbomRecheckMaxFailures {
					stop = err
					break
				}
				continue
			}
			inARow = 0
			checked++
			found += n
		}
	}
	if notAllowed > 0 {
		slog.WarnContext(ctx, "sboms not checked", "component", "monitoring", "sboms", notAllowed, "error", scanner.ErrMatchNotAllowed)
	}
	if checked+failed == 0 && stop == nil {
		return 0, nil
	}
	_ = m.store.RecordRun(context.WithoutCancel(ctx), JobSBOMRecheck, at, map[string]interface{}{
		"checked": checked, "failed": failed, "new_findings": found, "vulnerability_data_built_at": built,
	}, stop)
	slog.InfoContext(ctx, "sboms checked against vulnerability data", "component", "monitoring",
		"checked", checked, "failed", failed, "new_findings", found, "data_built_at", built)
	return checked, stop
}
