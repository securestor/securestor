package embedded

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/artifacttypes"
)

// A lifecycle stage can feed a device update channel. SyncChannel brings the channel
// in line with the stage; doing it again changes nothing.

// ErrNothingForDevices: the build has no firmware or OTA file.
var ErrNothingForDevices = errors.New("the build has no firmware or OTA update file")

// ChannelContent is what a stage holds of a project.
type ChannelContent struct {
	Project   string
	Channel   string // empty: only stop what was withdrawn
	Promotion uuid.UUID
	Artifacts []uuid.UUID // of the current build; none: the stage holds no build
	// Withdrawn are the promotions whose rollouts stop.
	Withdrawn       []uuid.UUID
	StartPercentage int
}

type channelFile struct {
	artifact, repository uuid.UUID
	name, hw, minVersion string
}

// SyncChannel stops the rollouts of withdrawn builds, then makes, starts or brings
// back a rollout for each update file of the current build.
func (s *Service) SyncChannel(ctx context.Context, tenantID uuid.UUID, in ChannelContent) (string, error) {
	// First of all: a withdrawn build must reach no more devices.
	res, err := s.db.ExecContext(ctx, `UPDATE ota_releases SET status = 'rolled_back', rollout_pct = 0, updated_at = CURRENT_TIMESTAMP
		WHERE tenant_id = $1 AND promotion_id = ANY($2) AND status <> 'rolled_back'`, tenantID, pq.Array(in.Withdrawn))
	if err != nil {
		return "", err
	}
	stopped, _ := res.RowsAffected()
	if in.Channel == "" || len(in.Artifacts) == 0 {
		return fmt.Sprintf("Stopped %d rollout(s)", stopped), nil
	}
	files, err := s.updateFiles(ctx, tenantID, in.Artifacts)
	if err != nil {
		return "", err
	}
	if len(files) == 0 {
		return "", ErrNothingForDevices
	}
	// Devices tell files apart by their hardware target only.
	seen := map[string]string{}
	for _, f := range files {
		for _, hw := range []string{f.hw, ""} {
			if other, ok := seen[f.repository.String()+"|"+hw]; ok {
				return "", fmt.Errorf("%w: %s and %s are for the same devices: give each its own hardware target (hw_target)", ErrInvalidInput, other, f.name)
			}
		}
		if f.hw == "" {
			for k, other := range seen {
				if strings.HasPrefix(k, f.repository.String()+"|") {
					return "", fmt.Errorf("%w: %s and %s are for the same devices: give each its own hardware target (hw_target)", ErrInvalidInput, other, f.name)
				}
			}
		}
		seen[f.repository.String()+"|"+f.hw] = f.name
	}
	var problems []error
	for _, f := range files {
		if err := s.syncFile(ctx, tenantID, in, f); err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	if len(problems) > 0 {
		return "", errors.Join(problems...)
	}
	return fmt.Sprintf("%d update file(s) in channel %s", len(files), in.Channel), nil
}

func (s *Service) updateFiles(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]channelFile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.artifact_id, a.repository_id, a.name, a.type, COALESCE(m.hw_target, ''), COALESCE(m.min_version, '')
		FROM artifacts a LEFT JOIN embedded_artifact_metadata m ON m.artifact_id = a.artifact_id AND m.tenant_id = a.tenant_id
		WHERE a.tenant_id = $1 AND a.artifact_id = ANY($2) ORDER BY a.name, a.artifact_id`, tenantID, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []channelFile
	for rows.Next() {
		var f channelFile
		var typ string
		if err := rows.Scan(&f.artifact, &f.repository, &f.name, &typ, &f.hw, &f.minVersion); err != nil {
			return nil, err
		}
		if t, ok := artifacttypes.Get(typ); ok && t.OTA {
			out = append(out, f)
		}
	}
	return out, rows.Err()
}

func (s *Service) syncFile(ctx context.Context, tenantID uuid.UUID, in ChannelContent, f channelFile) error {
	// A channel belongs to a repository. Two projects that share both would offer
	// their files to each other's devices.
	var other string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MIN(b.name), '') FROM ota_releases o
		JOIN promotions p ON p.promotion_id = o.promotion_id JOIN builds b ON b.build_id = p.build_id
		WHERE o.tenant_id = $1 AND o.repository_id = $2 AND o.channel = $3 AND o.target_group = $4 AND b.name <> $5
			AND o.status IN ('draft', 'rolling_out', 'paused', 'completed') AND `+sameHardware("o.hw_target", "$6"),
		tenantID, f.repository, in.Channel, defaultTargetGroup, in.Project, f.hw).Scan(&other)
	if err != nil {
		return err
	}
	if other != "" {
		return &PolicyViolationError{Reason: fmt.Sprintf("channel %s of this repository already updates the same devices for project %s: use another repository or a hardware target", in.Channel, other)}
	}
	r, err := scanRelease(s.db.QueryRowContext(ctx, `SELECT `+releaseColumns+` FROM ota_releases
		WHERE tenant_id = $1 AND artifact_id = $2 AND channel = $3 AND target_group = $4 AND status <> 'rolled_back'`,
		tenantID, f.artifact, in.Channel, defaultTargetGroup))
	switch {
	case isNoRows(err):
		if r, err = s.CreateRelease(ctx, tenantID, "lifecycle", &ReleaseInput{ArtifactID: f.artifact, Channel: in.Channel,
			HWTarget: f.hw, MinVersion: f.minVersion}); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE ota_releases SET promotion_id = $2, updated_at = CURRENT_TIMESTAMP WHERE release_id = $1`, r.ID, in.Promotion); err != nil {
		return err
	}
	switch {
	case r.Status == ReleaseDraft && in.StartPercentage > 0:
		_, err = s.UpdateRollout(ctx, tenantID, r.ID, &RolloutAction{Action: "start", Percentage: in.StartPercentage})
	case r.Status == ReleaseSuperseded:
		err = s.restore(ctx, tenantID, r)
	}
	return err
}

// restore brings back the rollout a rollback returns to. One that had reached all
// devices goes on. Any other waits for somebody to resume it: it may have been
// paused when it was superseded.
func (s *Service) restore(ctx context.Context, tenantID uuid.UUID, r *Release) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := supersede(ctx, tx, tenantID, r); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ota_releases SET status = CASE WHEN rollout_pct = 100 THEN 'completed' ELSE 'paused' END,
		updated_at = CURRENT_TIMESTAMP WHERE release_id = $1 AND status = 'superseded'`, r.ID); err != nil {
		return err
	}
	return tx.Commit()
}
