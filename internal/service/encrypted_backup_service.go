package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/database"
)

// EncryptedBackupService makes, lists and checks the installation's encrypted
// backups (internal/backup does the work).
type EncryptedBackupService struct {
	db            *sql.DB
	retentionDays int
	scheduler     *backup.Scheduler
	off           string
}

// Why backups are off.
const (
	BackupsOffSetting = "disabled" // BACKUP_ENABLED=false
	BackupsOffTestKey = "test_key" // ENCRYPTION_MODE=mock: its key is public
	BackupsOffInvalid = "invalid"  // the BACKUP_* settings are not usable
)

var (
	// ErrBackupsNotConfigured is returned when backups are off.
	ErrBackupsNotConfigured = errors.New("backups are off on this server (see the BACKUP_* settings in docs/production-hardening.md)")
	// ErrBackupNotFound is returned for an unknown backup.
	ErrBackupNotFound = errors.New("backup not found")
)

// BackupMetadata describes one backup.
type BackupMetadata struct {
	BackupID      uuid.UUID `json:"backup_id"`
	Contents      []string  `json:"contents"` // database, blobs
	Files         int       `json:"files"`    // stored files in it
	KEKKeyID      string    `json:"kek_key_id"`
	EncryptedSize int64     `json:"encrypted_size"`
	Checksum      string    `json:"checksum"` // SHA-256 of each encrypted part
	Timestamp     time.Time `json:"timestamp"`
	// ExpiresAt is when the backup may be deleted; the newest are kept longer.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Check is the last full read of the backup.
	Check *backup.Run `json:"check,omitempty"`
}

// BackupStatus is whether backups are made, and how the last ones went.
type BackupStatus struct {
	Configured    bool        `json:"configured"`
	OffReason     string      `json:"off_reason,omitempty"`
	IntervalHours int         `json:"interval_hours,omitempty"`
	RetentionDays int         `json:"retention_days,omitempty"`
	KeepMin       int         `json:"keep_min,omitempty"`
	Contents      []string    `json:"contents,omitempty"`
	Running       *backup.Run `json:"running,omitempty"`
	Last          *backup.Run `json:"last,omitempty"`
	LastSuccess   *time.Time  `json:"last_success,omitempty"`
}

// NewEncryptedBackupService creates the service; backups are kept for
// retentionDays (0: until deleted by hand).
func NewEncryptedBackupService(db *sql.DB, retentionDays int) *EncryptedBackupService {
	return &EncryptedBackupService{db: db, retentionDays: retentionDays, off: BackupsOffSetting}
}

// SetScheduler turns backups on.
func (ebs *EncryptedBackupService) SetScheduler(s *backup.Scheduler) { ebs.scheduler = s }

// SetOff records why backups are off.
func (ebs *EncryptedBackupService) SetOff(reason string) { ebs.off = reason }

// StartBackup starts a backup of the database and the files.
func (ebs *EncryptedBackupService) StartBackup(ctx context.Context) (uuid.UUID, error) {
	if ebs.scheduler == nil {
		return uuid.Nil, ErrBackupsNotConfigured
	}
	return ebs.scheduler.StartBackup(ctx)
}

// StartCheck starts a full read of a backup.
func (ebs *EncryptedBackupService) StartCheck(ctx context.Context, id uuid.UUID) (uuid.UUID, error) {
	if ebs.scheduler == nil {
		return uuid.Nil, ErrBackupsNotConfigured
	}
	if _, err := ebs.scheduler.Engine.Get(id); err != nil {
		return uuid.Nil, ErrBackupNotFound
	}
	return ebs.scheduler.StartCheck(ctx, id)
}

// ListBackups lists the backups, newest first.
func (ebs *EncryptedBackupService) ListBackups(ctx context.Context) ([]*BackupMetadata, error) {
	out := []*BackupMetadata{}
	if ebs.scheduler == nil {
		return out, nil
	}
	all, err := ebs.scheduler.Engine.List()
	if err != nil {
		return nil, err
	}
	state, err := ebs.scheduler.State(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		md := &BackupMetadata{BackupID: m.ID, Timestamp: m.CreatedAt, EncryptedSize: m.Size(), Check: state.Checks[m.ID]}
		for _, p := range m.Parts {
			md.Contents, md.Files, md.KEKKeyID = append(md.Contents, p.Name), md.Files+p.Files, p.KEKID
			if md.Checksum != "" {
				md.Checksum += ","
			}
			md.Checksum += p.Name + ":" + p.SHA256
		}
		if ebs.retentionDays > 0 {
			expires := m.CreatedAt.AddDate(0, 0, ebs.retentionDays)
			md.ExpiresAt = &expires
		}
		out = append(out, md)
	}
	return out, nil
}

// Status reports whether backups are made and how the last one went.
func (ebs *EncryptedBackupService) Status(ctx context.Context) (*BackupStatus, error) {
	if ebs.scheduler == nil {
		return &BackupStatus{OffReason: ebs.off}, nil
	}
	state, err := ebs.scheduler.State(ctx)
	if err != nil {
		return nil, err
	}
	return &BackupStatus{
		Configured: true, IntervalHours: int(ebs.scheduler.Interval / time.Hour), RetentionDays: ebs.retentionDays,
		KeepMin: ebs.scheduler.Engine.KeepMin(), Contents: ebs.scheduler.Engine.Contents(),
		Running: state.Running, Last: state.LastBackup, LastSuccess: state.LastSuccess,
	}, nil
}

// Health sums the status up for the platform screens.
func (ebs *EncryptedBackupService) Health(ctx context.Context) (status, message string, err error) {
	st, err := ebs.Status(ctx)
	if err != nil {
		return "", "", err
	}
	const layout = "2 January 2006 15:04 UTC"
	since := "No backup has been made yet."
	if st.LastSuccess != nil {
		since = "The last good backup is from " + st.LastSuccess.UTC().Format(layout) + "."
	}
	switch {
	case !st.Configured && st.OffReason == BackupsOffInvalid:
		return "degraded", "Backups are off: the BACKUP_* settings of this server are not valid. See its log.", nil
	case !st.Configured:
		return "not_configured", "Backups are off.", nil
	case st.Last != nil && st.Last.Status == backup.RunFailed:
		return "degraded", "The last backup failed. " + since, nil
	case st.LastSuccess != nil && time.Since(*st.LastSuccess) > 2*ebs.scheduler.Interval+time.Hour:
		return "degraded", "Backups are late. " + since, nil
	}
	return "healthy", since, nil
}

// FileEncryption counts stored versions.
type FileEncryption struct {
	Total     int64
	Encrypted int64
	// Unknown were pushed by a package client before it was recorded whether
	// they are encrypted; the server looks at them after it starts.
	Unknown int64
}

// EncryptedFiles counts the installation's stored versions and how many of
// them are encrypted. Uploads keep their key on the artifact; what package
// clients push keeps it in front of the content.
func (ebs *EncryptedBackupService) EncryptedFiles(ctx context.Context) (out FileEncryption, err error) {
	err = ebs.db.QueryRowContext(database.WithSystemScope(ctx), `SELECT COUNT(*),
			COUNT(*) FILTER (WHERE encrypted OR metadata->>'content_encrypted' = 'true'),
			COUNT(*) FILTER (WHERE encrypted IS NOT TRUE AND metadata->>'registry' = 'native' AND NOT metadata ? 'content_encrypted')
		FROM artifacts`).Scan(&out.Total, &out.Encrypted, &out.Unknown)
	if err != nil {
		return out, fmt.Errorf("count encrypted files: %w", err)
	}
	return out, nil
}
