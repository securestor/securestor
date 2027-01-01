package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
)

// Leaving describes files of repositories that are about to go somewhere that
// SecureStor does not control, such as a transfer bundle.
type Leaving struct {
	TenantID     uuid.UUID
	Repositories []uuid.UUID
	To           string // for the audit log, for example: transfer bundle "May"
	UserID       *uuid.UUID
	By           string
	Platform     bool   // a platform administrator asks
	Reason       string // why there is an exception
	// Confined has the names of the repositories that need the exception. Set
	// by MayLeave
	Confined []string
}

// MayLeave returns nil if the files may leave their zones, and a *Refused if
// not. An exception needs a platform administrator, a reason and a record in
// the audit log. Ask for each transfer.
func (m *Manager) MayLeave(ctx context.Context, l Leaving) error {
	if len(l.Repositories) == 0 {
		return nil
	}
	ids := make([]string, len(l.Repositories))
	for i, id := range l.Repositories {
		ids[i] = id.String()
	}
	rows, err := m.DB.QueryContext(database.WithTenantScope(ctx, l.TenantID), `
		SELECT COALESCE(r.name, ''), COALESCE(z.confined, false), r.repository_id IS NOT NULL
		FROM unnest($2::uuid[]) AS asked(id)
		LEFT JOIN repositories r ON r.repository_id = asked.id AND r.tenant_id = $1
		LEFT JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, $3)
		ORDER BY 1`, l.TenantID, pq.Array(ids), DefaultID)
	if err != nil {
		return fmt.Errorf("look up the storage zones: %w", err)
	}
	defer rows.Close()
	l.Confined = nil
	for rows.Next() {
		var name string
		var confined, there bool
		if err := rows.Scan(&name, &confined, &there); err != nil {
			return err
		}
		if !there {
			return ErrNoRepository
		}
		if confined && !slices.Contains(l.Confined, name) {
			l.Confined = append(l.Confined, name)
		}
	}
	if err := rows.Err(); err != nil || len(l.Confined) == 0 {
		return err
	}
	l.Reason = strings.TrimSpace(l.Reason)
	names := strings.Join(l.Confined, ", ")
	switch {
	case !l.Platform:
		return refuse("Files of these repositories may not leave their storage zone: %s. Only a platform administrator can make an exception.", names)
	case l.Reason == "":
		return refuse("Give the reason why files of these repositories may leave their storage zone: %s.", names)
	case m.OnLeft == nil:
		return errors.New("an exception for a storage zone cannot be recorded")
	}
	if err := m.OnLeft(ctx, l); err != nil {
		return fmt.Errorf("record the exception for a storage zone: %w", err)
	}
	return nil
}

// Limits are the rules for scans of a repository's files.
type Limits struct{ Confined, Offline bool }

// ScanLimits returns the rules for scans of a repository's files. Those of a
// repository that does not exist may do nothing.
func (m *Manager) ScanLimits(ctx context.Context, tenantID, repositoryID uuid.UUID) (Limits, error) {
	var l Limits
	err := m.DB.QueryRowContext(database.WithTenantScope(ctx, tenantID), `SELECT z.confined, NOT z.online_lookups FROM repositories r
		JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, $3) WHERE r.tenant_id = $1 AND r.repository_id = $2`, tenantID, repositoryID, DefaultID).Scan(&l.Confined, &l.Offline)
	if errors.Is(err, sql.ErrNoRows) {
		return Limits{true, true}, nil
	}
	return l, err
}

// What happens when a file of a confined zone is uploaded to another zone.
const (
	SameFileAllow = "allow"
	SameFileWarn  = "warn"
	SameFileBlock = "block"
)

// SameFile is a file of a confined zone that was uploaded to another zone.
type SameFile struct {
	TenantID, RepositoryID uuid.UUID // where it was uploaded
	Name, Version          string
	Checksum               string
	UploadedBy             *uuid.UUID
	Blocked                bool
	// Where it was before. For administrators, not for the uploader
	ConfinedRepository string
	ConfinedZone       string
}

// CheckSameFile compares a new file with those of confined zones of the tenant.
// It reports whether the upload is to be refused. Files are compared as a whole:
// not the layers of an image, for example.
func (m *Manager) CheckSameFile(ctx context.Context, s SameFile) (blocked bool, err error) {
	if s.Checksum == "" {
		return false, nil
	}
	var rule string
	err = m.DB.QueryRowContext(database.WithTenantScope(ctx, s.TenantID), `
		SELECT z.same_file, r.name, z.name
		FROM storage_zones z
		JOIN repositories r ON COALESCE(r.zone_id, $4) = z.zone_id AND r.tenant_id = $1
		JOIN artifacts a ON a.repository_id = r.repository_id AND a.tenant_id = $1 AND a.checksum IN ($3::text, 'sha256:' || $3::text)
		WHERE z.confined AND z.same_file <> 'allow' AND r.repository_id <> $2
		  AND z.zone_id <> (SELECT COALESCE(t.zone_id, $4) FROM repositories t WHERE t.repository_id = $2 AND t.tenant_id = $1)
		ORDER BY z.same_file = 'block' DESC, r.name LIMIT 1`, s.TenantID, s.RepositoryID, strings.TrimPrefix(s.Checksum, "sha256:"), DefaultID).
		Scan(&rule, &s.ConfinedRepository, &s.ConfinedZone)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("compare a file with the confined storage zones: %w", err)
	}
	s.Blocked = rule == SameFileBlock
	if m.OnSameFile != nil {
		m.OnSameFile(context.WithoutCancel(ctx), s)
	}
	return s.Blocked, nil
}

// Statement is what the administrator says about something that SecureStor
// cannot check.
type Statement struct {
	Text string    `json:"text"`
	By   string    `json:"by"`
	At   time.Time `json:"at"`
}

// BackupPlace is what was stated about where the backups are, or nil.
func (m *Manager) BackupPlace(ctx context.Context) (*Statement, error) {
	var s Statement
	err := m.DB.QueryRowContext(database.WithSystemScope(ctx), `SELECT statement, stated_by, stated_at FROM storage_statements WHERE subject = 'backup_place'`).Scan(&s.Text, &s.By, &s.At)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("load a statement: %w", err)
	}
	return &s, nil
}

// StateBackupPlace records where the backups are.
func (m *Manager) StateBackupPlace(ctx context.Context, text, by string) error {
	if text = strings.TrimSpace(text); text == "" || len(text) > 500 {
		return refuse("Enter where the backup folder is, in up to 500 characters.")
	}
	_, err := m.DB.ExecContext(database.WithSystemScope(ctx), `INSERT INTO storage_statements (subject, statement, stated_by) VALUES ('backup_place', $1, $2)
		ON CONFLICT (subject) DO UPDATE SET statement = $1, stated_by = $2, stated_at = now()`, text, by)
	return err
}
