package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/database"
)

// EncryptedBackupService makes, lists and verifies the installation's
// encrypted backups (internal/backup does the work).
type EncryptedBackupService struct {
	db            *sql.DB
	retentionDays int
	engine        *backup.Engine
}

// ErrBackupsNotConfigured is returned when no backup engine is set.
var ErrBackupsNotConfigured = errors.New("database backups are not configured (see BACKUP_* settings in docs/production-hardening.md)")

// BackupMetadata describes one backup.
type BackupMetadata struct {
	BackupID      uuid.UUID  `json:"backup_id"`
	BackupType    string     `json:"backup_type"`
	KEKKeyID      string     `json:"kek_key_id"`
	EncryptedSize int64      `json:"encrypted_size"`
	Checksum      string     `json:"checksum"` // SHA-256 of each encrypted part
	Timestamp     time.Time  `json:"timestamp"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// NewEncryptedBackupService creates the service; backups are kept for
// retentionDays (0: until deleted by hand).
func NewEncryptedBackupService(db *sql.DB, retentionDays int) *EncryptedBackupService {
	return &EncryptedBackupService{db: db, retentionDays: retentionDays}
}

// SetEngine makes database backups real: pg_dump plus the blob store,
// streamed into authenticated encryption.
func (ebs *EncryptedBackupService) SetEngine(e *backup.Engine) { ebs.engine = e }

// Engine returns the backup engine, or nil.
func (ebs *EncryptedBackupService) Engine() *backup.Engine { return ebs.engine }

func (ebs *EncryptedBackupService) metadata(m *backup.Manifest) *BackupMetadata {
	md := &BackupMetadata{BackupID: m.ID, BackupType: "database", Timestamp: m.CreatedAt, EncryptedSize: m.Size()}
	for _, p := range m.Parts {
		md.KEKKeyID = p.KEKID
		if md.Checksum != "" {
			md.Checksum += ","
		}
		md.Checksum += p.Name + ":" + p.SHA256
	}
	if ebs.retentionDays > 0 {
		expires := m.CreatedAt.AddDate(0, 0, ebs.retentionDays)
		md.ExpiresAt = &expires
	}
	return md
}

// BackupDatabase creates an encrypted backup of the database and the files.
func (ebs *EncryptedBackupService) BackupDatabase(ctx context.Context) (*BackupMetadata, error) {
	if ebs.engine == nil {
		return nil, ErrBackupsNotConfigured
	}
	m, err := ebs.engine.Create(ctx)
	if err != nil {
		return nil, err
	}
	md := ebs.metadata(m)
	slog.InfoContext(ctx, "backup created on request", "component", "backup", "backup_id", md.BackupID)
	return md, nil
}

// ListBackups lists the backups, newest first.
func (ebs *EncryptedBackupService) ListBackups() ([]*BackupMetadata, error) {
	out := []*BackupMetadata{}
	if ebs.engine == nil {
		return out, nil
	}
	all, err := ebs.engine.List()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		out = append(out, ebs.metadata(m))
	}
	return out, nil
}

// EncryptedFiles counts the installation's stored versions and how many of
// them are encrypted.
func (ebs *EncryptedBackupService) EncryptedFiles(ctx context.Context) (total, encrypted int64, err error) {
	err = ebs.db.QueryRowContext(database.WithSystemScope(ctx),
		`SELECT COUNT(*), COUNT(*) FILTER (WHERE encrypted) FROM artifacts`).Scan(&total, &encrypted)
	if err != nil {
		return 0, 0, fmt.Errorf("count encrypted files: %w", err)
	}
	return total, encrypted, nil
}
