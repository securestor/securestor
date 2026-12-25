package embedded

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/artifacttypes"
)

// Release statuses.
const (
	ReleaseDraft       = "draft"
	ReleaseRollingOut  = "rolling_out"
	ReleasePaused      = "paused"
	ReleaseCompleted   = "completed"
	ReleaseRolledBack  = "rolled_back"
	ReleaseSuperseded  = "superseded"
	DeviceOffered      = "offered"
	DeviceDownloaded   = "downloaded"
	DeviceInstalled    = "installed"
	DeviceFailed       = "failed"
	DeviceRolledBack   = "rolled_back"
	defaultChannel     = "stable"
	defaultTargetGroup = "all"
)

var identRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// allowed release status transitions
var releaseTransitions = map[string][]string{
	ReleaseDraft:      {ReleaseRollingOut},
	ReleaseRollingOut: {ReleasePaused, ReleaseCompleted, ReleaseRolledBack},
	ReleasePaused:     {ReleaseRollingOut, ReleaseRolledBack},
	ReleaseCompleted:  {ReleaseRolledBack},
}

func canTransition(from, to string) bool {
	for _, s := range releaseTransitions[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Release is a staged rollout of one artifact to a channel and device group.
type Release struct {
	ID           uuid.UUID  `json:"release_id"`
	RepositoryID uuid.UUID  `json:"repository_id"`
	ArtifactID   uuid.UUID  `json:"artifact_id"`
	Version      string     `json:"version"`
	Channel      string     `json:"channel"`
	TargetGroup  string     `json:"target_group"`
	HWTarget     string     `json:"hw_target,omitempty"`
	MinVersion   string     `json:"min_version,omitempty"`
	RolloutPct   int        `json:"rollout_pct"`
	Status       string     `json:"status"`
	Supersedes   *uuid.UUID `json:"supersedes,omitempty"`
	ReleaseNotes string     `json:"release_notes,omitempty"`
	CreatedBy    string     `json:"created_by,omitempty"`
	Stats        *Stats     `json:"stats,omitempty"`
}

// Stats summarises device reports for a release.
type Stats struct {
	Offered    int `json:"offered"`
	Downloaded int `json:"downloaded"`
	Installed  int `json:"installed"`
	Failed     int `json:"failed"`
	RolledBack int `json:"rolled_back"`
}

// ReleaseInput creates a draft release.
type ReleaseInput struct {
	ArtifactID   uuid.UUID `json:"artifact_id"`
	Channel      string    `json:"channel"`
	TargetGroup  string    `json:"target_group"`
	HWTarget     string    `json:"hw_target"`
	MinVersion   string    `json:"min_version"`
	ReleaseNotes string    `json:"release_notes"`
}

// CreateRelease creates a draft release after checking the artifact, signature and version policy.
func (s *Service) CreateRelease(ctx context.Context, tenantID uuid.UUID, createdBy string, in *ReleaseInput) (*Release, error) {
	if in.Channel == "" {
		in.Channel = defaultChannel
	}
	if in.TargetGroup == "" {
		in.TargetGroup = defaultTargetGroup
	}
	if !identRe.MatchString(in.Channel) || !identRe.MatchString(in.TargetGroup) {
		return nil, fmt.Errorf("%w: channel and target_group must be 1-64 characters of letters, digits, '.', '_' or '-'", ErrInvalidInput)
	}
	if in.MinVersion != "" && !IsValidVersion(in.MinVersion) {
		return nil, fmt.Errorf("%w: min_version is not a valid version", ErrInvalidInput)
	}
	if len(in.ReleaseNotes) > 10000 || len(in.HWTarget) > 100 {
		return nil, fmt.Errorf("%w: release_notes or hw_target too long", ErrInvalidInput)
	}

	repoID, artType, version, err := s.artifactRef(ctx, tenantID, in.ArtifactID)
	if err != nil {
		return nil, err
	}
	if t, ok := artifacttypes.Get(artType); !ok || !t.OTA {
		return nil, fmt.Errorf("%w: artifact type %q cannot be released over the air", ErrInvalidInput, artType)
	}
	if !IsValidVersion(version) {
		return nil, fmt.Errorf("%w: artifact version %q is not a valid version for OTA", ErrInvalidInput, version)
	}

	policy, err := s.GetPolicy(ctx, tenantID, repoID)
	if err != nil {
		return nil, err
	}
	if err := s.requireVerified(ctx, tenantID, in.ArtifactID, policy); err != nil {
		return nil, err
	}
	if err := s.requireSBOM(ctx, tenantID, in.ArtifactID, policy); err != nil {
		return nil, err
	}

	if policy.EnforceAntiDowngrade {
		rows, err := s.db.QueryContext(ctx, `
			SELECT version FROM ota_releases
			WHERE tenant_id = $1 AND repository_id = $2 AND channel = $3 AND target_group = $4 AND status <> 'draft'
				AND artifact_id <> $5 AND `+sameHardware("hw_target", "$6"),
			tenantID, repoID, in.Channel, in.TargetGroup, in.ArtifactID, in.HWTarget)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			if CompareVersions(version, v) <= 0 {
				return nil, &PolicyViolationError{Reason: fmt.Sprintf("version %s is not newer than existing release %s (anti-downgrade)", version, v)}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	r := &Release{RepositoryID: repoID, ArtifactID: in.ArtifactID, Version: version, Channel: in.Channel,
		TargetGroup: in.TargetGroup, HWTarget: in.HWTarget, MinVersion: in.MinVersion, ReleaseNotes: in.ReleaseNotes,
		Status: ReleaseDraft, CreatedBy: createdBy}
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO ota_releases (tenant_id, repository_id, artifact_id, version, channel, target_group, hw_target,
			min_version, release_notes, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),NULLIF($10,''))
		RETURNING release_id`,
		tenantID, repoID, in.ArtifactID, version, in.Channel, in.TargetGroup, in.HWTarget, in.MinVersion, in.ReleaseNotes, createdBy).
		Scan(&r.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: a release for this artifact, channel and target group may already exist", ErrInvalidInput)
	}
	return r, nil
}

// sameHardware is SQL for: a release for the hardware in column and one for the
// hardware in param can be offered to the same device. No hardware means all of it.
func sameHardware(column, param string) string {
	return fmt.Sprintf(`(COALESCE(%[1]s, '') = '' OR %[2]s = '' OR %[1]s = %[2]s)`, column, param)
}

// supersede ends the releases that r replaces: those still served to its channel and
// group, for the same hardware or, when r is for all hardware, for any.
func supersede(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID, r *Release) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE ota_releases SET status = 'superseded', updated_at = CURRENT_TIMESTAMP
		WHERE tenant_id = $1 AND repository_id = $2 AND channel = $3 AND target_group = $4
		  AND release_id <> $5 AND status IN ('rolling_out','completed','paused') AND ($6 = '' OR hw_target = $6)`,
		tenantID, r.RepositoryID, r.Channel, r.TargetGroup, r.ID, r.HWTarget)
	return err
}

func isNoRows(err error) bool { return errors.Is(err, sql.ErrNoRows) }

func (s *Service) requireVerified(ctx context.Context, tenantID, artifactID uuid.UUID, policy *TrustPolicy) error {
	if !policy.RequireSignature {
		return nil
	}
	var status string
	err := s.db.QueryRowContext(ctx, `SELECT signature_status FROM embedded_artifact_metadata WHERE artifact_id = $1 AND tenant_id = $2`,
		artifactID, tenantID).Scan(&status)
	if err == sql.ErrNoRows {
		status = StatusUnsigned
	} else if err != nil {
		return err
	}
	if status != StatusVerified {
		return &PolicyViolationError{Reason: fmt.Sprintf("repository requires a verified signature; artifact signature status is %q", status)}
	}
	return nil
}

const releaseColumns = `release_id, repository_id, artifact_id, version, channel, target_group, hw_target, min_version,
	rollout_pct, status, supersedes, release_notes, created_by`

type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanRelease(row rowScanner) (*Release, error) {
	r := &Release{}
	var hw, minV, notes, by sql.NullString
	var sup uuid.NullUUID
	if err := row.Scan(&r.ID, &r.RepositoryID, &r.ArtifactID, &r.Version, &r.Channel, &r.TargetGroup, &hw, &minV,
		&r.RolloutPct, &r.Status, &sup, &notes, &by); err != nil {
		return nil, err
	}
	r.HWTarget, r.MinVersion, r.ReleaseNotes, r.CreatedBy = hw.String, minV.String, notes.String, by.String
	if sup.Valid {
		r.Supersedes = &sup.UUID
	}
	return r, nil
}

// GetRelease returns a release with device statistics.
func (s *Service) GetRelease(ctx context.Context, tenantID, releaseID uuid.UUID) (*Release, error) {
	r, err := scanRelease(s.db.QueryRowContext(ctx, `SELECT `+releaseColumns+` FROM ota_releases WHERE release_id = $1 AND tenant_id = $2`, releaseID, tenantID))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Stats, err = s.releaseStats(ctx, releaseID)
	return r, err
}

func (s *Service) releaseStats(ctx context.Context, releaseID uuid.UUID) (*Stats, error) {
	st := &Stats{}
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM ota_device_reports WHERE release_id = $1 GROUP BY status`, releaseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return nil, err
		}
		switch status {
		case DeviceOffered:
			st.Offered = n
		case DeviceDownloaded:
			st.Downloaded = n
		case DeviceInstalled:
			st.Installed = n
		case DeviceFailed:
			st.Failed = n
		case DeviceRolledBack:
			st.RolledBack = n
		}
	}
	return st, rows.Err()
}

// ListReleases lists a repository's releases, newest first.
func (s *Service) ListReleases(ctx context.Context, tenantID, repositoryID uuid.UUID, channel string) ([]*Release, error) {
	q := `SELECT ` + releaseColumns + ` FROM ota_releases WHERE tenant_id = $1 AND repository_id = $2`
	args := []interface{}{tenantID, repositoryID}
	if channel != "" {
		q += ` AND channel = $3`
		args = append(args, channel)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY created_at DESC LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Release{}
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RolloutAction changes a release's state or rollout percentage.
type RolloutAction struct {
	Action     string `json:"action"` // start, set_percentage, pause, resume, complete, rollback
	Percentage int    `json:"percentage"`
}

// UpdateRollout applies a state change atomically.
func (s *Service) UpdateRollout(ctx context.Context, tenantID, releaseID uuid.UUID, a *RolloutAction) (*Release, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	r, err := scanRelease(tx.QueryRowContext(ctx, `SELECT `+releaseColumns+` FROM ota_releases WHERE release_id = $1 AND tenant_id = $2 FOR UPDATE`, releaseID, tenantID))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	newStatus, newPct := r.Status, r.RolloutPct
	switch a.Action {
	case "start":
		if a.Percentage < 1 || a.Percentage > 100 {
			return nil, fmt.Errorf("%w: percentage must be 1-100", ErrInvalidInput)
		}
		newStatus, newPct = ReleaseRollingOut, a.Percentage
	case "resume":
		newStatus = ReleaseRollingOut
	case "pause":
		newStatus = ReleasePaused
	case "complete":
		newStatus, newPct = ReleaseCompleted, 100
	case "rollback":
		newStatus, newPct = ReleaseRolledBack, 0
	case "set_percentage":
		if r.Status != ReleaseRollingOut && r.Status != ReleasePaused {
			return nil, fmt.Errorf("%w: percentage can only change while a release is rolling out or paused", ErrInvalidInput)
		}
		if a.Percentage < r.RolloutPct || a.Percentage > 100 {
			return nil, fmt.Errorf("%w: percentage can only increase (current %d)", ErrInvalidInput, r.RolloutPct)
		}
		newPct = a.Percentage
	default:
		return nil, fmt.Errorf("%w: unknown action %q", ErrInvalidInput, a.Action)
	}

	if newStatus != r.Status && !canTransition(r.Status, newStatus) {
		return nil, fmt.Errorf("%w: cannot change a release from %s to %s", ErrInvalidInput, r.Status, newStatus)
	}

	if newStatus == ReleaseRollingOut && r.Status == ReleaseDraft {
		policy, err := s.GetPolicy(ctx, tenantID, r.RepositoryID)
		if err != nil {
			return nil, err
		}
		if err := s.requireVerified(ctx, tenantID, r.ArtifactID, policy); err != nil {
			return nil, err
		}
		// The newest release replaces any release still serving this channel and group.
		if err := supersede(ctx, tx, tenantID, r); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE ota_releases SET status = $1, rollout_pct = $2, updated_at = CURRENT_TIMESTAMP WHERE release_id = $3`,
		newStatus, newPct, r.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetRelease(ctx, tenantID, releaseID)
}

// DeviceCheck is a device asking whether an update is available.
type DeviceCheck struct {
	DeviceID       string `json:"device_id"`
	CurrentVersion string `json:"current_version"`
	HWTarget       string `json:"hw_target"`
	TargetGroup    string `json:"target_group"`
}

// Offer is the update a device should install.
type Offer struct {
	ReleaseID       uuid.UUID `json:"release_id"`
	ArtifactID      uuid.UUID `json:"artifact_id"`
	Version         string    `json:"version"`
	SHA256          string    `json:"sha256"`
	DownloadPath    string    `json:"download_path"`
	SignatureStatus string    `json:"signature_status"`
}

// rolloutBucket maps a device to a stable bucket 0-99 for a release, so a device keeps its
// place as the percentage grows and different releases pick different devices first.
func rolloutBucket(deviceID string, releaseID uuid.UUID) int {
	sum := sha256.Sum256([]byte(releaseID.String() + "|" + deviceID))
	return int(binary.BigEndian.Uint32(sum[:4]) % 100)
}

// CheckForUpdate returns the update a device should install, or nil if it is up to date or not
// yet selected by the rollout. Devices are never offered an older or equal version.
func (s *Service) CheckForUpdate(ctx context.Context, tenantID, repositoryID uuid.UUID, channel string, d *DeviceCheck) (*Offer, string, error) {
	if channel == "" {
		channel = defaultChannel
	}
	if d.DeviceID == "" || len(d.DeviceID) > 255 || !IsValidVersion(d.CurrentVersion) {
		return nil, "", fmt.Errorf("%w: device_id and a valid current_version are required", ErrInvalidInput)
	}
	if d.TargetGroup == "" {
		d.TargetGroup = defaultTargetGroup
	}
	if _, err := s.repositoryOwnedBy(ctx, tenantID, repositoryID); err != nil {
		return nil, "", err
	}
	policy, err := s.GetPolicy(ctx, tenantID, repositoryID)
	if err != nil {
		return nil, "", err
	}

	rows, err := s.db.QueryContext(ctx, `SELECT `+releaseColumns+` FROM ota_releases
		WHERE tenant_id = $1 AND repository_id = $2 AND channel = $3 AND status IN ('rolling_out','completed')
		  AND (target_group = 'all' OR target_group = $4) AND (hw_target IS NULL OR hw_target = $5)`,
		tenantID, repositoryID, channel, d.TargetGroup, d.HWTarget)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()

	var best *Release
	reason := "up to date"
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, "", err
		}
		if CompareVersions(r.Version, d.CurrentVersion) <= 0 {
			continue
		}
		if r.MinVersion != "" && CompareVersions(d.CurrentVersion, r.MinVersion) < 0 {
			reason = fmt.Sprintf("device must first update to at least %s", r.MinVersion)
			continue
		}
		if r.Status == ReleaseRollingOut && rolloutBucket(d.DeviceID, r.ID) >= r.RolloutPct {
			reason = "update available but not yet rolled out to this device"
			continue
		}
		if best == nil || CompareVersions(r.Version, best.Version) > 0 {
			best = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	if best == nil {
		return nil, reason, nil
	}

	var checksum string
	var status sql.NullString
	err = s.db.QueryRowContext(ctx, `
		SELECT a.checksum, m.signature_status FROM artifacts a
		LEFT JOIN embedded_artifact_metadata m ON m.artifact_id = a.artifact_id
		WHERE a.artifact_id = $1 AND a.tenant_id = $2`, best.ArtifactID, tenantID).Scan(&checksum, &status)
	if err != nil {
		return nil, "", err
	}
	sigStatus := status.String
	if sigStatus == "" {
		sigStatus = StatusUnsigned
	}
	if policy.RequireSignature && sigStatus != StatusVerified {
		return nil, "release blocked: artifact signature is not verified", nil
	}
	if policy.RequireSBOM {
		has, err := s.hasSBOM(ctx, tenantID, best.ArtifactID)
		if err != nil {
			return nil, "", err
		}
		if !has {
			return nil, "release blocked: artifact has no SBOM", nil
		}
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO ota_device_reports (release_id, tenant_id, device_id, from_version, status)
		VALUES ($1,$2,$3,$4,'offered') ON CONFLICT (release_id, device_id) DO NOTHING`,
		best.ID, tenantID, d.DeviceID, d.CurrentVersion); err != nil {
		return nil, "", err
	}
	return &Offer{ReleaseID: best.ID, ArtifactID: best.ArtifactID, Version: best.Version, SHA256: checksum,
		DownloadPath: "/api/v1/artifacts/" + best.ArtifactID.String() + "/download", SignatureStatus: sigStatus}, "update available", nil
}

// DeviceReport is a device reporting the outcome of an update.
type DeviceReport struct {
	DeviceID string `json:"device_id"`
	Status   string `json:"status"`
	Error    string `json:"error"`
}

// ReportResult tells the caller whether the report halted the rollout.
type ReportResult struct {
	AutoHalted bool   `json:"auto_halted"`
	Status     string `json:"release_status"`
}

// ReportDevice records a device outcome and pauses the rollout if failures exceed the policy threshold.
func (s *Service) ReportDevice(ctx context.Context, tenantID, releaseID uuid.UUID, rep *DeviceReport) (*ReportResult, error) {
	switch rep.Status {
	case DeviceDownloaded, DeviceInstalled, DeviceFailed, DeviceRolledBack:
	default:
		return nil, fmt.Errorf("%w: status must be downloaded, installed, failed or rolled_back", ErrInvalidInput)
	}
	if rep.DeviceID == "" || len(rep.DeviceID) > 255 || len(rep.Error) > 2000 {
		return nil, fmt.Errorf("%w: invalid device_id or error", ErrInvalidInput)
	}
	rel, err := s.GetRelease(ctx, tenantID, releaseID)
	if err != nil {
		return nil, err
	}

	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO ota_device_reports (release_id, tenant_id, device_id, status, error)
		VALUES ($1,$2,$3,$4,NULLIF($5,''))
		ON CONFLICT (release_id, device_id) DO UPDATE SET status = EXCLUDED.status, error = EXCLUDED.error, reported_at = CURRENT_TIMESTAMP`,
		releaseID, tenantID, rep.DeviceID, rep.Status, rep.Error); err != nil {
		return nil, err
	}

	res := &ReportResult{Status: rel.Status}
	if rep.Status != DeviceFailed && rep.Status != DeviceRolledBack {
		return res, nil
	}

	policy, err := s.GetPolicy(ctx, tenantID, rel.RepositoryID)
	if err != nil {
		return nil, err
	}
	st, err := s.releaseStats(ctx, releaseID)
	if err != nil {
		return nil, err
	}
	bad := st.Failed + st.RolledBack
	total := bad + st.Installed
	if rel.Status == ReleaseRollingOut && total >= policy.AutoHaltMinReports && bad*100 >= policy.AutoHaltFailurePct*total {
		r, err := s.db.ExecContext(ctx, `UPDATE ota_releases SET status = 'paused', updated_at = CURRENT_TIMESTAMP
			WHERE release_id = $1 AND status = 'rolling_out'`, releaseID)
		if err != nil {
			return nil, err
		}
		if n, _ := r.RowsAffected(); n > 0 {
			res.AutoHalted, res.Status = true, ReleasePaused
		}
	}
	return res, nil
}
