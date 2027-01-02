package replicate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
)

// Policies of a repository.
const (
	PolicyInherit = "inherit" // follow the tenant's switch
	PolicyNever   = "never"   // its files are never copied
)

// ErrCopiesOff says that a file was not copied because the tenant or its
// repository does not want copies, or has no storage nodes. It is not a failure.
var ErrCopiesOff = errors.New("copies are turned off")

// ErrRecallOpen refuses to turn copying on while copies are being removed: new
// copies could be removed with the old ones.
var ErrRecallOpen = errors.New("copies are being recalled; wait until that is finished, or cancel it")

// ErrNoRepository means that the tenant has no such repository.
var ErrNoRepository = errors.New("repository not found")

// State is what applies to a tenant and, if one was asked for, a repository.
type State struct {
	TenantOn bool
	Policy   string // of the repository
	// Zoned: the repository is in a storage zone whose files are not copied to
	// the storage nodes.
	Zoned bool
	// Targets is to how many zones the repository's zone copies.
	Targets int
}

// On reports whether files are copied.
func (s State) On() bool {
	return s.TenantOn && s.Policy != PolicyNever && (!s.Zoned || s.Targets > 0)
}

// nodesOn reports whether files are copied to the storage nodes.
func (s State) nodesOn() bool { return s.TenantOn && s.Policy != PolicyNever && !s.Zoned }

type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
}

// ReadState reads the settings. A tenant that has never saved any has copying
// on. repositoryID may be uuid.Nil for the tenant alone.
func ReadState(ctx context.Context, q rowQueryer, tenantID, repositoryID uuid.UUID) (State, error) {
	var s State
	var policy sql.NullString
	err := q.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT enable_replication_default FROM tenant_replication_config WHERE tenant_id = $1), true),
		       (SELECT copy_policy FROM repositories WHERE tenant_id = $1 AND repository_id = $2),
		       COALESCE((SELECT z.kind <> 'default' OR z.confined FROM repositories r
		                 JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, '00000000-0000-0000-0000-000000000001')
		                 WHERE r.tenant_id = $1 AND r.repository_id = $2), false),
		       (SELECT count(*) FROM repositories r
		        JOIN storage_zone_targets t ON t.zone_id = COALESCE(r.zone_id, '00000000-0000-0000-0000-000000000001')
		        JOIN storage_zones z ON z.zone_id = t.target_id
		        WHERE r.tenant_id = $1 AND r.repository_id = $2
		          AND (z.all_tenants OR EXISTS (SELECT 1 FROM storage_zone_tenants a WHERE a.zone_id = z.zone_id AND a.tenant_id = $1)))`,
		tenantID, repositoryID).Scan(&s.TenantOn, &policy, &s.Zoned, &s.Targets)
	if err != nil {
		return State{}, fmt.Errorf("read the copy settings: %w", err)
	}
	if repositoryID != uuid.Nil && !policy.Valid {
		return State{}, ErrNoRepository
	}
	s.Policy = policy.String
	return s, nil
}

// Repository names one.
type Repository struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// NeverCopied lists the tenant's repositories whose files are never copied.
func NeverCopied(ctx context.Context, db *sql.DB, tenantID uuid.UUID) ([]Repository, error) {
	rows, err := db.QueryContext(database.WithTenantScope(ctx, tenantID),
		`SELECT repository_id, name FROM repositories WHERE tenant_id = $1 AND copy_policy = 'never' ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Repository{}
	for rows.Next() {
		var r Repository
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// copyGrace is added to a copy's time limit before its entry no longer counts.
const copyGrace = 5 * time.Minute

// maxCopyTime limits a copy whose caller set no limit.
const maxCopyTime = 30 * time.Minute

// begin announces a copy and then reads the settings, in this order: see
// copies_in_progress in the schema. Call end when the copy is finished. If the
// settings cannot be read nothing is copied.
func (rs *ReplicationService) begin(ctx context.Context, tenantID, repositoryID uuid.UUID) (end func(), err error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, errors.New("a copy needs a time limit")
	}
	ctx = database.WithTenantScope(ctx, tenantID)
	id := uuid.New()
	if _, err := rs.db.ExecContext(ctx, `
		INSERT INTO copies_in_progress (copy_id, tenant_id, repository_id, expires_at)
		VALUES ($1, $2, NULLIF($3, $4::uuid), now() + $5 * INTERVAL '1 second')`,
		id, tenantID, repositoryID, uuid.Nil, int((time.Until(deadline) + copyGrace).Seconds())); err != nil {
		return nil, fmt.Errorf("announce a copy: %w", err)
	}
	end = func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, err := rs.db.ExecContext(ctx, `DELETE FROM copies_in_progress WHERE copy_id = $1`, id); err != nil {
			slog.WarnContext(ctx, "a finished copy is still listed as in progress until it expires", "component", "replication", "error", err)
		}
	}
	s, err := ReadState(ctx, rs.db, tenantID, repositoryID)
	if err == nil && !s.nodesOn() || errors.Is(err, ErrNoRepository) { // deleted meanwhile
		err = ErrCopiesOff
	}
	if err != nil {
		end()
		return nil, err
	}
	return end, nil
}

// limitedReader ends with the context: a copy must not go on after the time
// that it announced.
type limitedReader struct {
	ctx context.Context
	r   io.Reader
}

func (l limitedReader) Read(p []byte) (int, error) {
	if err := l.ctx.Err(); err != nil {
		return 0, err
	}
	return l.r.Read(p)
}

// lockSettings holds a tenant's copy settings for the transaction, so that a
// recall cannot start while copying is being turned on, or the other way round.
func lockSettings(ctx context.Context, tx *sql.Tx, tenantID uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO tenant_replication_config (tenant_id) VALUES ($1) ON CONFLICT (tenant_id) DO NOTHING`, tenantID); err != nil {
		return err
	}
	var one int
	return tx.QueryRowContext(ctx, `SELECT 1 FROM tenant_replication_config WHERE tenant_id = $1 FOR UPDATE`, tenantID).Scan(&one)
}

// notWhileRecalling refuses a change that turns copying on for something that
// is being recalled. repositoryID is uuid.Nil for the tenant's switch.
func notWhileRecalling(ctx context.Context, tx *sql.Tx, tenantID, repositoryID uuid.UUID) error {
	var busy bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM copy_recalls c LEFT JOIN repositories r ON r.repository_id = c.repository_id AND r.tenant_id = c.tenant_id
			WHERE c.tenant_id = $1 AND (c.state = 'open' OR c.lease_until > now())
			  AND (c.repository_id IS NULL OR c.repository_id = $2 OR ($2 = $3::uuid AND r.copy_policy = 'inherit')))`,
		tenantID, repositoryID, uuid.Nil).Scan(&busy)
	if err == nil && busy {
		return ErrRecallOpen
	}
	return err
}

// SetTenant turns copying on or off for a tenant and returns what it was.
func SetTenant(ctx context.Context, db *sql.DB, tenantID uuid.UUID, on bool) (was bool, err error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	err = inTx(ctx, db, func(tx *sql.Tx) error {
		if err := lockSettings(ctx, tx, tenantID); err != nil {
			return err
		}
		s, err := ReadState(ctx, tx, tenantID, uuid.Nil)
		if err != nil {
			return err
		}
		if was = s.TenantOn; was == on {
			return nil
		}
		if on {
			if err := notWhileRecalling(ctx, tx, tenantID, uuid.Nil); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE tenant_replication_config SET enable_replication_default = $2, updated_at = now() WHERE tenant_id = $1`, tenantID, on)
		if err == nil && on {
			err = compareZones(ctx, tx)
		}
		return err
	})
	return was, err
}

// SetRepository sets a repository's policy and returns what it was.
func SetRepository(ctx context.Context, db *sql.DB, tenantID, repositoryID uuid.UUID, policy string) (was string, err error) {
	if policy != PolicyInherit && policy != PolicyNever {
		return "", fmt.Errorf("invalid copy policy %q", policy)
	}
	ctx = database.WithTenantScope(ctx, tenantID)
	err = inTx(ctx, db, func(tx *sql.Tx) error {
		if err := lockSettings(ctx, tx, tenantID); err != nil {
			return err
		}
		s, err := ReadState(ctx, tx, tenantID, repositoryID)
		if err != nil {
			return err
		}
		if was = s.Policy; was == policy {
			return nil
		}
		if s.TenantOn && policy == PolicyInherit {
			if err := notWhileRecalling(ctx, tx, tenantID, repositoryID); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE repositories SET copy_policy = $3, updated_at = now() WHERE tenant_id = $1 AND repository_id = $2`, tenantID, repositoryID, policy)
		if err == nil && policy == PolicyInherit {
			err = compareZones(ctx, tx)
		}
		return err
	})
	return was, err
}

// compareZones has the copies between storage zones compared with the settings
// soon: files that are there already get copies, too.
func compareZones(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE storage_zones z SET copies_checked_at = NULL
		WHERE copies_checked_at IS NOT NULL AND EXISTS (SELECT 1 FROM storage_zone_targets t WHERE t.zone_id = z.zone_id)`)
	return err
}

func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
