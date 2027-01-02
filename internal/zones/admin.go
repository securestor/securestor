package zones

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// ErrNoZone means that there is no such zone.
var ErrNoZone = errors.New("there is no such storage zone")

// Zone is a zone as the platform administrator sees it.
type Zone struct {
	ID           uuid.UUID   `json:"id"`
	Name         string      `json:"name"`
	Description  string      `json:"description"`
	Kind         string      `json:"kind"`
	Confined     bool        `json:"confined"`
	Remote       bool        `json:"remote"`         // in an object store
	Online       bool        `json:"online_lookups"` // scans may look up package names on the internet
	SameFile     string      `json:"same_file"`      // of a confined zone: allow, warn or block
	InBackup     bool        `json:"in_backup"`      // of a folder
	NotSeenBy    []string    `json:"not_seen_by"`    // servers that cannot use the folder
	AllTenants   bool        `json:"all_tenants"`
	TenantIDs    []uuid.UUID `json:"tenant_ids"`
	Settings     Settings    `json:"settings"`
	Keys         bool        `json:"keys"` // saved credentials, rather than the server's identity
	Files        int64       `json:"files"`
	Bytes        int64       `json:"bytes"`
	Repositories int64       `json:"repositories"`
	Tenants      int64       `json:"tenants"` // that have files or repositories in it
	Counting     bool        `json:"counting"`
	State        string      `json:"state"` // ok, unavailable
	// Copies describes the zones that get copies of its files
	Copies []CopyProgress `json:"copies"`
	// CopyFiles counts the copies in it of files of other zones
	CopyFiles  int64      `json:"copy_files"`
	CopyBytes  int64      `json:"copy_bytes"`
	FromCopies *time.Time `json:"read_from_copies_at,omitempty"` // files were read from copies, because the zone failed
	Check      *ZoneCheck `json:"check,omitempty"`
	Message    string     `json:"message,omitempty"`
	CreatedBy  string     `json:"created_by,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// record is a row of storage_zones.
type record struct {
	Zone
	secrets, zoneKey string
	revision         int64
}

const zoneColumns = `zone_id, name, description, kind, confined, online_lookups, same_file, in_backup, all_tenants, settings, secrets, zone_key, revision, created_by, created_at`

func scanZone(row interface{ Scan(...any) error }) (*record, error) {
	var z record
	var raw []byte
	if err := row.Scan(&z.ID, &z.Name, &z.Description, &z.Kind, &z.Confined, &z.Online, &z.SameFile, &z.InBackup, &z.AllTenants, &raw, &z.secrets, &z.zoneKey, &z.revision, &z.CreatedBy, &z.CreatedAt); err != nil {
		return nil, err
	}
	z.Keys, z.TenantIDs, z.NotSeenBy = z.secrets != "", []uuid.UUID{}, []string{}
	return &z, json.Unmarshal(raw, &z.Settings)
}

func loadZone(ctx context.Context, db execer, id uuid.UUID) (*record, error) {
	z, err := scanZone(db.QueryRowContext(ctx, `SELECT `+zoneColumns+` FROM storage_zones WHERE zone_id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoZone
	}
	if err != nil {
		return nil, fmt.Errorf("load the storage zone: %w", err)
	}
	return z, nil
}

const listOrder = ` ORDER BY kind = 'default' DESC, lower(name)`

// List describes every zone and asks each store whether it answers.
func (m *Manager) List(ctx context.Context) ([]*Zone, error) {
	ctx = database.WithSystemScope(ctx)
	rows, err := m.DB.QueryContext(ctx, `SELECT `+zoneColumns+` FROM storage_zones`+listOrder)
	if err != nil {
		return nil, fmt.Errorf("list the storage zones: %w", err)
	}
	defer rows.Close()
	byID := map[uuid.UUID]*record{}
	var all []*record
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		byID[z.ID] = z
		all = append(all, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	if err := m.count(ctx, byID); err != nil {
		return nil, err
	}
	copies, err := m.progress(ctx, uuid.Nil)
	if err != nil {
		return nil, err
	}
	checks, err := m.checks(ctx)
	if err != nil {
		return nil, err
	}
	for _, z := range all {
		z.Copies, z.Check = append([]CopyProgress{}, copies[z.ID]...), checks[z.ID]
	}
	for _, z := range all {
		if z.Kind == KindFolder {
			hosts, err := m.serversNotSeeing(ctx, z.ID)
			if err != nil {
				return nil, err
			}
			z.NotSeenBy = append(z.NotSeenBy, hosts...)
		}
	}
	var wg sync.WaitGroup
	for _, z := range all {
		wg.Go(func() {
			z.State = "ok"
			if err := m.probe(ctx, z); err != nil {
				slog.WarnContext(ctx, "a storage zone does not answer", "component", "storage", "zone_id", z.ID, "error", err)
				z.State, z.Message = "unavailable", explain(err)
			}
		})
	}
	wg.Wait()
	out := make([]*Zone, len(all))
	for i, z := range all {
		z.Remote = m.choice(z).Remote
		out[i] = &z.Zone
	}
	return out, nil
}

func explain(err error) string {
	var u *Unavailable
	if errors.As(err, &u) {
		err = u.Err
	}
	var na *notApproved
	if errors.As(err, &na) {
		return fmt.Sprintf("The folder %q is not approved on this server any more (STORAGE_ZONE_DIRS).", na.folder)
	}
	if errors.Is(err, storage.ErrNotMounted) {
		return "This server does not see the folder of the zone. Is the drive mounted? Until then its files cannot be used, and nothing is written elsewhere."
	}
	if errors.Is(err, os.ErrNotExist) {
		return "This server does not see the disk of the zone."
	}
	if errors.Is(err, storage.ErrUnavailable) {
		return "The zone did not answer in time."
	}
	return storage.ExplainStoreError(err)
}

func (m *Manager) probe(ctx context.Context, z *record) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if z.Kind == KindFolder {
		return within(ctx, func() error {
			p, err := m.zone(ctx, z.ID, z.revision)
			if err != nil {
				return err
			}
			return p.own.Here()
		})
	}
	p, err := m.zone(ctx, z.ID, z.revision)
	if err != nil {
		return err
	}
	store := p.store
	if p.own != nil {
		if store = p.own.Store(); store == nil {
			return nil
		}
	}
	return store.List(ctx, "securestor-health-check", func(string, int64) error { return nil })
}

func (m *Manager) count(ctx context.Context, zones map[uuid.UUID]*record) error {
	each := func(query string, fn func(rows *sql.Rows) error) error {
		rows, err := m.DB.QueryContext(ctx, query)
		if err != nil {
			return fmt.Errorf("count the files of the storage zones: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := fn(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	var id uuid.UUID
	if err := each(`SELECT zone_id, count(*), COALESCE(sum(size), 0) FROM blob_locations GROUP BY zone_id`, func(r *sql.Rows) error {
		var n, size int64
		if err := r.Scan(&id, &n, &size); err != nil {
			return err
		}
		if z := zones[id]; z != nil {
			z.Files, z.Bytes = n, size
		}
		return nil
	}); err != nil {
		return err
	}
	if err := each(`SELECT COALESCE(zone_id, '`+DefaultID.String()+`'), count(*), count(DISTINCT tenant_id) FROM repositories GROUP BY 1`, func(r *sql.Rows) error {
		var n, tenants int64
		if err := r.Scan(&id, &n, &tenants); err != nil {
			return err
		}
		if z := zones[id]; z != nil {
			z.Repositories, z.Tenants = n, tenants
		}
		return nil
	}); err != nil {
		return err
	}
	if err := each(`SELECT zone_id, count(*), COALESCE(sum(size), 0) FROM blob_copies WHERE object_key <> '' GROUP BY zone_id`, func(r *sql.Rows) error {
		var n, size int64
		if err := r.Scan(&id, &n, &size); err != nil {
			return err
		}
		if z := zones[id]; z != nil {
			z.CopyFiles, z.CopyBytes = n, size
		}
		return nil
	}); err != nil {
		return err
	}
	if err := each(`SELECT zone_id, read_from_copies_at FROM storage_zones WHERE read_from_copies_at > now() - interval '1 day'`, func(r *sql.Rows) error {
		var at time.Time
		if err := r.Scan(&id, &at); err != nil {
			return err
		}
		if z := zones[id]; z != nil {
			z.FromCopies = &at
		}
		return nil
	}); err != nil {
		return err
	}
	if err := each(`SELECT zone_id, tenant_id FROM storage_zone_tenants`, func(r *sql.Rows) error {
		var tenant uuid.UUID
		if err := r.Scan(&id, &tenant); err != nil {
			return err
		}
		if z := zones[id]; z != nil {
			z.TenantIDs = append(z.TenantIDs, tenant)
		}
		return nil
	}); err != nil {
		return err
	}
	if z := zones[DefaultID]; z != nil {
		return m.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM repositories WHERE unrecorded_files)`).Scan(&z.Counting)
	}
	return nil
}

// Input is what a platform administrator enters about a zone. A nil field is
// not changed.
type Input struct {
	Name        *string
	Description *string
	Kind        string
	Confined    *bool
	Online      *bool
	SameFile    *string
	InBackup    *bool
	Folder      string  // of a new folder zone
	Location    *string // of a folder zone: where the drive is, as the administrator says
	AllTenants  *bool
	TenantIDs   *[]uuid.UUID
	Provider    *string
	// Connection is of an object store. For an existing zone only the
	// credentials, the certificate and how the store is addressed count.
	Connection *storage.ObjectStoreCheck
	KeepKeys   bool // use the saved credentials
	Reason     string
	By         string
}

// rules takes over what the input says about the rules of the zone.
func (z *record) rules(in Input) error {
	if in.Online != nil {
		z.Online = *in.Online
	}
	if in.SameFile != nil {
		if !slices.Contains([]string{SameFileAllow, SameFileWarn, SameFileBlock}, *in.SameFile) {
			return refuse("The rule for the same file is allow, warn or block.")
		}
		z.SameFile = *in.SameFile
	}
	if in.InBackup != nil {
		if z.Kind != KindFolder && !*in.InBackup {
			return refuse("Only a zone in a folder can be left out of the backup.")
		}
		z.InBackup = *in.InBackup
	}
	if in.Location != nil && z.Kind == KindFolder {
		if z.Settings.Location = strings.TrimSpace(*in.Location); len(z.Settings.Location) > 200 {
			return refuse("Enter a location of up to 200 characters.")
		}
	}
	return nil
}

func cleanName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return "", refuse("Enter a name of up to 100 characters.")
	}
	return name, nil
}

func nameTaken(err error) error {
	var pe *pq.Error
	if errors.As(err, &pe) && pe.Code == "23505" {
		if pe.Constraint == "idx_storage_zones_single" {
			return refuse("There is a zone on the servers' disks already.")
		}
		if pe.Constraint == "idx_storage_zones_folder" {
			return refuse("There is a zone in this folder already.")
		}
		return refuse("There is a zone with this name already.")
	}
	if errors.As(err, &pe) && pe.Code == "23503" && pe.Table == "storage_zone_tenants" {
		return refuse("One of the organizations does not exist any more. Reload the page.")
	}
	return err
}

// Check tests a connection. Nothing is saved.
func (m *Manager) Check(ctx context.Context, in storage.ObjectStoreCheck) (*storage.CheckResult, error) {
	res, err := in.RunStrict(ctx)
	if err != nil {
		return nil, refuse("Check the settings: %v", err)
	}
	return res, nil
}

// Create tests and saves a zone. A failed test is in the result, and nothing
// is saved then.
func (m *Manager) Create(ctx context.Context, in Input) (uuid.UUID, *storage.CheckResult, error) {
	sctx := database.WithSystemScope(ctx)
	if in.Name == nil {
		return uuid.Nil, nil, refuse("Enter a name.")
	}
	name, err := cleanName(*in.Name)
	if err != nil {
		return uuid.Nil, nil, err
	}
	z := &record{Zone: Zone{ID: uuid.New(), Name: name, Kind: in.Kind, CreatedBy: in.By}}
	if in.Description != nil {
		z.Description = strings.TrimSpace(*in.Description)
	}
	z.Confined = in.Confined != nil && *in.Confined
	z.Online, z.SameFile, z.InBackup = true, SameFileWarn, true
	if err := z.rules(in); err != nil {
		return uuid.Nil, nil, err
	}
	z.AllTenants = in.AllTenants != nil && *in.AllTenants
	if in.TenantIDs != nil {
		z.TenantIDs = *in.TenantIDs
	}
	hosts, err := m.ServersNotReady(ctx)
	if err != nil {
		return uuid.Nil, nil, err
	}
	if len(hosts) > 0 {
		return uuid.Nil, nil, refuse("Every server must run this version first. Not ready: %s. If you have just stopped or updated it, wait two minutes.", strings.Join(hosts, ", "))
	}

	var res *storage.CheckResult
	cleanup := func() {}
	switch in.Kind {
	case KindDisk:
		if m.Disk == nil {
			return uuid.Nil, nil, refuse("The zone Default is on the servers' disks already.")
		}
		var there bool
		if err := m.DB.QueryRowContext(sctx, `SELECT EXISTS (SELECT 1 FROM storage_zones WHERE kind = 'disk')`).Scan(&there); err != nil {
			return uuid.Nil, nil, err
		}
		if there {
			return uuid.Nil, nil, refuse("There is a zone on the servers' disks already.")
		}
		if _, err := m.Disk(); err != nil {
			return uuid.Nil, nil, fmt.Errorf("prepare the disk zone: %w", err)
		}
		if err := os.WriteFile(m.diskMarker(z.ID), []byte("A storage zone of SecureStor is on this disk. The servers use this file to recognise it.\n"), 0o600); err != nil {
			return uuid.Nil, nil, fmt.Errorf("mark the disk: %w", err)
		}
		cleanup = func() { os.Remove(m.diskMarker(z.ID)) }
	case KindFolder:
		z.Settings.Folder = in.Folder
		if cleanup, err = m.prepareFolder(ctx, z); err != nil {
			return uuid.Nil, nil, err
		}
	case KindObjectStore:
		if m.NoObjectStores != "" {
			return uuid.Nil, nil, refuse("%s", m.NoObjectStores)
		}
		if in.Connection == nil {
			return uuid.Nil, nil, refuse("Enter the connection.")
		}
		var k secrets
		z.Settings, k = split(*in.Connection)
		if in.Provider != nil {
			z.Settings.Provider = *in.Provider
		}
		if z.secrets, err = m.Seal.sealSecrets(k); err != nil {
			return uuid.Nil, nil, err
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return uuid.Nil, nil, err
		}
		if z.zoneKey, err = m.Seal.seal(key); err != nil {
			return uuid.Nil, nil, err
		}
		check := join(z.Settings, k)
		if res, err = m.Check(ctx, check); err != nil || !res.OK {
			return uuid.Nil, res, err
		}
		if err := m.take(ctx, check, z.ID); err != nil {
			return uuid.Nil, nil, err
		}
		cleanup = func() { m.release(ctx, check) }
	default:
		return uuid.Nil, nil, refuse("The kind of a zone is disk, folder or object_store.")
	}
	if err := m.inTx(sctx, func(tx *sql.Tx) error { return insertZone(sctx, tx, z) }); err != nil {
		cleanup()
		return uuid.Nil, nil, nameTaken(err)
	}
	return z.ID, res, nil
}

func insertZone(ctx context.Context, tx *sql.Tx, z *record) error {
	raw, err := json.Marshal(z.Settings)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO storage_zones (zone_id, name, description, kind, confined, all_tenants, settings, secrets, zone_key, created_by, online_lookups, same_file, in_backup)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		z.ID, z.Name, z.Description, z.Kind, z.Confined, z.AllTenants, raw, z.secrets, z.zoneKey, z.CreatedBy, z.Online, z.SameFile, z.InBackup); err != nil {
		return err
	}
	return setTenants(ctx, tx, z.ID, z.TenantIDs)
}

func setTenants(ctx context.Context, tx *sql.Tx, id uuid.UUID, tenants []uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM storage_zone_tenants WHERE zone_id = $1`, id); err != nil {
		return err
	}
	for _, t := range tenants {
		if _, err := tx.ExecContext(ctx, `INSERT INTO storage_zone_tenants (zone_id, tenant_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, t); err != nil {
			return err
		}
	}
	return nil
}

// release removes the marker from a bucket that is not used any more.
func (m *Manager) release(ctx context.Context, in storage.ObjectStoreCheck) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	store, err := in.Open(ctx)
	if err == nil {
		err = store.Delete(ctx, ownerKey)
	}
	if err != nil {
		slog.WarnContext(ctx, "the marker of a storage zone is still in its bucket", "component", "storage", "object", ownerKey, "error", err)
	}
}

// Change is what an update did, for the audit log.
type Change struct{ Was, Is Zone }

// Update changes a zone. Files stay where they are.
func (m *Manager) Update(ctx context.Context, id uuid.UUID, in Input) (*Change, *storage.CheckResult, error) {
	ctx = database.WithSystemScope(ctx)
	z, err := loadZone(ctx, m.DB, id)
	if err != nil {
		return nil, nil, err
	}
	was := z.Zone
	if in.Name != nil {
		if z.Name, err = cleanName(*in.Name); err != nil {
			return nil, nil, err
		}
	}
	if in.Description != nil {
		z.Description = strings.TrimSpace(*in.Description)
	}
	if in.AllTenants != nil {
		z.AllTenants = *in.AllTenants
	}
	if in.Confined != nil {
		z.Confined = *in.Confined
	}
	if err := z.rules(in); err != nil {
		return nil, nil, err
	}
	if was.Confined && !z.Confined && strings.TrimSpace(in.Reason) == "" {
		return nil, nil, refuse("Give the reason why files may leave this zone from now on.")
	}
	var res *storage.CheckResult
	if in.Connection != nil {
		if z.Kind != KindObjectStore {
			return nil, nil, refuse("This zone has no connection.")
		}
		next, k := split(*in.Connection)
		// The place itself stays: the files are there
		s := z.Settings
		s.Region, s.Endpoint, s.PathStyle, s.CACert, s.PartSizeMB = next.Region, next.Endpoint, next.PathStyle, next.CACert, next.PartSizeMB
		if in.KeepKeys {
			if s.Endpoint != z.Settings.Endpoint && z.secrets != "" {
				return nil, nil, refuse("Enter the keys again, because the endpoint is another one.") // it would get the saved ones
			}
			if k, err = m.Seal.openSecrets(z.secrets); err != nil {
				return nil, nil, err
			}
		}
		if s.Backend == "azure" && s.AccountURL == "" && k.ConnectionString == "" {
			return nil, nil, refuse("Enter the connection string.")
		}
		if z.secrets, err = m.Seal.sealSecrets(k); err != nil {
			return nil, nil, err
		}
		check := join(s, k)
		if res, err = m.Check(ctx, check); err != nil || !res.OK {
			return nil, res, err
		}
		if err := m.taken(ctx, check, id); err != nil {
			return nil, nil, err
		}
		z.Settings, z.Keys = s, z.secrets != ""
	}
	raw, err := json.Marshal(z.Settings)
	if err != nil {
		return nil, nil, err
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		if err := rulesLock(ctx, tx); err != nil {
			return err
		}
		done, err := tx.ExecContext(ctx, `UPDATE storage_zones SET name = $2, description = $3, confined = $4, all_tenants = $5, settings = $6, secrets = $7,
			revision = revision + $8, online_lookups = $10, same_file = $11, in_backup = $12, updated_at = now(), copies_checked_at = NULL WHERE zone_id = $1 AND revision = $9`,
			id, z.Name, z.Description, z.Confined, z.AllTenants, raw, z.secrets, btoi(in.Connection != nil), z.revision, z.Online, z.SameFile, z.InBackup)
		if err != nil {
			return err
		}
		if n, err := done.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return refuse("The zone has just changed. Reload the page and try again.")
		}
		if in.TenantIDs != nil {
			if err := setTenants(ctx, tx, id, *in.TenantIDs); err != nil {
				return err
			}
		}
		if err := confinedTargets(ctx, tx); err != nil {
			return err
		}
		if z.Confined && !was.Confined {
			// Of targets that it does not have any more
			var left bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM blob_copies c JOIN storage_zones z ON z.zone_id = c.zone_id AND NOT z.confined
					JOIN blob_locations l ON l.tenant_id = c.tenant_id AND l.repository_id = c.repository_id AND l.storage_id = c.storage_id
					WHERE l.zone_id = $1 AND c.object_key <> '')
				OR EXISTS (SELECT 1 FROM blob_pending p JOIN storage_zones z ON z.zone_id = p.zone_id AND NOT z.confined
					JOIN repositories r ON r.tenant_id = p.tenant_id AND r.repository_id = p.repository_id
					WHERE p.is_copy AND p.zone_id <> $1 AND COALESCE(r.zone_id, $2) = $1)`, id, DefaultID).Scan(&left); err != nil {
				return err
			}
			if left {
				return refuse("There are still copies of its files in other zones. They are being removed; try again when they are gone.")
			}
		}
		if z.Kind == KindDefault && z.Confined && !was.Confined {
			// Copies on the replication nodes are not allowed any more
			_, err = tx.ExecContext(ctx, `
				INSERT INTO zone_moves (tenant_id, repository_id, repository_name, from_zone, to_zone, from_name, to_name, created_by)
				SELECT tenant_id, repository_id, name, $1, $1, $2, $2, $3 FROM repositories WHERE COALESCE(zone_id, $1) = $1 ON CONFLICT DO NOTHING`, id, z.Name, in.By)
		}
		return err
	})
	if err != nil {
		return nil, nil, nameTaken(err)
	}
	return &Change{was, z.Zone}, res, nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Delete removes a zone that nothing uses.
func (m *Manager) DeleteZone(ctx context.Context, id uuid.UUID) (*Zone, error) {
	ctx = database.WithSystemScope(ctx)
	if id == DefaultID {
		return nil, refuse("The zone Default cannot be deleted.")
	}
	z, err := loadZone(ctx, m.DB, id)
	if err != nil {
		return nil, err
	}
	var sources sql.NullString
	if err := m.DB.QueryRowContext(ctx, `SELECT string_agg(z.name, ', ' ORDER BY z.name) FROM storage_zone_targets t JOIN storage_zones z ON z.zone_id = t.zone_id WHERE t.target_id = $1`, id).Scan(&sources); err != nil {
		return nil, err
	}
	if sources.Valid {
		return nil, refuse("Other zones copy to this zone: %s. Turn that off first.", sources.String)
	}
	var copies int64
	if err := m.DB.QueryRowContext(ctx, `SELECT count(*) FROM blob_copies WHERE zone_id = $1`, id).Scan(&copies); err != nil {
		return nil, err
	}
	if copies > 0 {
		return nil, refuse("There are still %d copies in the zone. They are being removed; try again when they are gone.", copies)
	}
	var repos, files, rest, tenants int64
	if err := m.DB.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM repositories WHERE zone_id = $1), (SELECT count(*) FROM blob_locations WHERE zone_id = $1),
		(SELECT count(*) FROM blob_pending WHERE zone_id = $1), (SELECT count(*) FROM tenants WHERE default_zone_id = $1)`, id).Scan(&repos, &files, &rest, &tenants); err != nil {
		return nil, err
	}
	switch {
	case repos > 0:
		return nil, refuse("The zone is used by %d repositories. Move or delete them first.", repos)
	case files > 0:
		return nil, refuse("There are %d files in the zone. Wait until they have been moved or deleted.", files)
	case rest > 0:
		return nil, refuse("The zone still has %d old files that are kept for running downloads or uploads, or could not be removed. Try again in an hour.", rest)
	case tenants > 0:
		return nil, refuse("The zone is the default of %d organizations. Choose another one for them first.", tenants)
	}
	if _, err := m.DB.ExecContext(ctx, `DELETE FROM storage_zones WHERE zone_id = $1`, id); err != nil {
		var pe *pq.Error
		if errors.As(err, &pe) && pe.Code == "23503" {
			return nil, refuse("The zone has just been used. Reload the page.")
		}
		return nil, err
	}
	if z.Kind == KindDisk {
		os.Remove(m.diskMarker(id))
	} else if z.Kind == KindFolder {
		m.removeFolder(ctx, z)
	} else if check, err := m.Seal.connection(z); err == nil {
		m.release(ctx, check)
	}
	m.mu.Lock()
	delete(m.open, id)
	m.mu.Unlock()
	return &z.Zone, nil
}

// Choice is a zone as a tenant sees it.
type Choice struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Kind        string    `json:"kind"`
	Provider    string    `json:"provider,omitempty"`
	Region      string    `json:"region,omitempty"`
	Remote      bool      `json:"remote"`   // in an object store, not on the servers' disks
	Confined    bool      `json:"confined"` // files may not leave it
	Encrypted   bool      `json:"encrypted"`
	Allowed     bool      `json:"allowed"` // for new repositories
	Default     bool      `json:"default"` // of the tenant
}

func (m *Manager) choice(z *record) Choice {
	c := Choice{ID: z.ID, Name: z.Name, Description: z.Description, Kind: z.Kind, Provider: z.Settings.Provider, Region: z.Settings.Region, Confined: z.Confined,
		Encrypted: z.Kind == KindObjectStore, Remote: z.Kind == KindObjectStore || z.Kind == KindDefault && m.Default.ObjectStore() != nil}
	if c.Provider == "" {
		c.Provider = z.Settings.Backend
	}
	return c
}

const allowedZone = `(z.all_tenants OR EXISTS (SELECT 1 FROM storage_zone_tenants a WHERE a.zone_id = z.zone_id AND a.tenant_id = $1))`

// Choices lists the zones that the tenant may use or has repositories in.
func (m *Manager) Choices(ctx context.Context, tenantID uuid.UUID) ([]Choice, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	rows, err := m.DB.QueryContext(ctx, `SELECT `+zoneColumns+`, `+allowedZone+`,
			zone_id = COALESCE((SELECT default_zone_id FROM tenants WHERE tenant_id = $1), $2)
		FROM storage_zones z WHERE `+allowedZone+` OR EXISTS (SELECT 1 FROM repositories r WHERE r.tenant_id = $1 AND COALESCE(r.zone_id, $2) = z.zone_id)`+listOrder, tenantID, DefaultID)
	if err != nil {
		return nil, fmt.Errorf("list the storage zones: %w", err)
	}
	defer rows.Close()
	out := []Choice{}
	for rows.Next() {
		var allowed, def bool
		z, err := scanZone(extraScan{rows, []any{&allowed, &def}})
		if err != nil {
			return nil, err
		}
		c := m.choice(z)
		c.Allowed, c.Default = allowed, def && allowed
		out = append(out, c)
	}
	return out, rows.Err()
}

type extraScan struct {
	*sql.Rows
	extra []any
}

func (e extraScan) Scan(dest ...any) error { return e.Rows.Scan(append(dest, e.extra...)...) }

func (m *Manager) allowed(ctx context.Context, q execer, tenantID, zoneID uuid.UUID) error {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT `+allowedZone+` FROM storage_zones z WHERE z.zone_id = $2`, tenantID, zoneID).Scan(&ok)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !ok {
		return refuse("This storage zone does not exist, or your organization may not use it.")
	}
	return err
}

// ForNewRepository returns the zone of a new repository: the one asked for, or
// the tenant's default.
func (m *Manager) ForNewRepository(ctx context.Context, tenantID uuid.UUID, asked *uuid.UUID) (uuid.UUID, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	id := DefaultID
	if asked != nil {
		id = *asked
	} else if err := m.DB.QueryRowContext(ctx, `SELECT COALESCE(default_zone_id, $2) FROM tenants WHERE tenant_id = $1`, tenantID, DefaultID).Scan(&id); err != nil {
		return id, fmt.Errorf("look up the default storage zone: %w", err)
	}
	if err := m.allowed(ctx, m.DB, tenantID, id); err != nil {
		var r *Refused
		if asked == nil && errors.As(err, &r) {
			return id, refuse("The default storage zone of your organization cannot be used any more. Choose another one for this repository.")
		}
		return id, err
	}
	return id, nil
}

// SetTenantDefault chooses the zone of the tenant's new repositories.
func (m *Manager) SetTenantDefault(ctx context.Context, tenantID, zoneID uuid.UUID) error {
	ctx = database.WithTenantScope(ctx, tenantID)
	if err := m.allowed(ctx, m.DB, tenantID, zoneID); err != nil {
		return err
	}
	_, err := m.DB.ExecContext(ctx, `UPDATE tenants SET default_zone_id = NULLIF($2, $3::uuid) WHERE tenant_id = $1`, tenantID, zoneID, DefaultID)
	return err
}

// Actor is who moves a repository.
type Actor struct {
	Name     string
	Platform bool // a platform administrator
	Reason   string
}

// RepositoryZone is the zone of a repository and its move, if one is open.
type RepositoryZone struct {
	Zone Choice `json:"zone"`
	Move *Move  `json:"move,omitempty"`
}

// OfRepository describes where the files of a repository are kept.
func (m *Manager) OfRepository(ctx context.Context, tenantID, repositoryID uuid.UUID) (*RepositoryZone, error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	z, err := scanZone(m.DB.QueryRowContext(ctx, `SELECT `+zoneColumns+` FROM storage_zones WHERE zone_id =
		(SELECT COALESCE(zone_id, $3) FROM repositories WHERE tenant_id = $1 AND repository_id = $2)`, tenantID, repositoryID, DefaultID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoRepository
	}
	if err != nil {
		return nil, fmt.Errorf("load the storage zone: %w", err)
	}
	out := &RepositoryZone{Zone: m.choice(z)}
	if err := m.allowed(ctx, m.DB, tenantID, z.ID); err == nil {
		out.Zone.Allowed = true
	}
	moves, err := m.Moves(ctx, tenantID, repositoryID, 1)
	if err == nil && len(moves) > 0 {
		out.Move = moves[0]
	}
	return out, err
}

// MoveRepository gives a repository another zone. New files go there at once;
// Run moves the others.
func (m *Manager) MoveRepository(ctx context.Context, tenantID, repositoryID, zoneID uuid.UUID, by Actor) (from, to string, err error) {
	ctx = database.WithTenantScope(ctx, tenantID)
	by.Reason = strings.TrimSpace(by.Reason)
	if hosts, err := m.ServersNotReady(ctx); err != nil {
		return "", "", err
	} else if len(hosts) > 0 {
		return "", "", refuse("Every server must run this version first. Not ready: %s. If you have just stopped or updated it, wait two minutes.", strings.Join(hosts, ", "))
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		var name string
		var cur uuid.UUID
		err := tx.QueryRowContext(ctx, `SELECT name, COALESCE(zone_id, $3) FROM repositories WHERE tenant_id = $1 AND repository_id = $2 FOR UPDATE`,
			tenantID, repositoryID, DefaultID).Scan(&name, &cur)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoRepository
		}
		if err != nil {
			return err
		}
		if err := m.allowed(ctx, tx, tenantID, zoneID); err != nil {
			return err
		}
		was, err := loadZone(ctx, tx, cur)
		if err != nil {
			return err
		}
		is, err := loadZone(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if from, to = was.Name, is.Name; cur == zoneID {
			return refuse("The repository is in this zone already.")
		}
		if was.Confined {
			if !by.Platform {
				return refuse("Files may not leave the zone %q. Only a platform administrator can move this repository.", was.Name)
			}
			if by.Reason == "" {
				return refuse("Give the reason why the files may leave the zone %q.", was.Name)
			}
		}
		copied := is.Kind == KindDefault && !is.Confined
		if !copied {
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM storage_zone_targets WHERE zone_id = $1)`, zoneID).Scan(&copied); err != nil {
				return err
			}
		}
		if copied {
			var recall bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM copy_recalls WHERE tenant_id = $1 AND repository_id = $2 AND state = 'open' AND NOT (nodes_only AND $3))`, tenantID, repositoryID, is.Kind != KindDefault || is.Confined).Scan(&recall); err != nil {
				return err
			}
			if recall {
				return refuse("Copies of this repository are being recalled. Wait until that is finished, or cancel it.")
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repositories SET zone_id = NULLIF($3, $4::uuid), updated_at = now() WHERE tenant_id = $1 AND repository_id = $2`,
			tenantID, repositoryID, zoneID, DefaultID); err != nil {
			return err
		}
		// Files that are there already may have no copies, because the repository
		// was in another zone
		if _, err := tx.ExecContext(ctx, `UPDATE storage_zones SET copies_checked_at = NULL
			WHERE zone_id = $1 AND EXISTS (SELECT 1 FROM storage_zone_targets WHERE zone_id = $1)`, zoneID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE zone_moves SET state = 'replaced', finished_at = now() WHERE tenant_id = $1 AND repository_id = $2 AND state = 'open'`, tenantID, repositoryID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO zone_moves (tenant_id, repository_id, repository_name, from_zone, to_zone, from_name, to_name, reason, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, tenantID, repositoryID, name, cur, zoneID, was.Name, is.Name, by.Reason, by.Name)
		return err
	})
	return from, to, err
}

// ConvertConnection makes a zone of the store that an earlier build of the
// Storage page has connected, if Default does not use it.
func (m *Manager) ConvertConnection(ctx context.Context) error {
	ctx = database.WithSystemScope(ctx)
	if m.NoObjectStores != "" {
		return nil
	}
	settings, sealed, state, by, err := loadConnection(ctx, m.DB)
	if errors.Is(err, sql.ErrNoRows) || err == nil && state == "switched" {
		return nil
	}
	if err != nil {
		return err
	}
	if hosts, err := m.ServersNotReady(ctx); err != nil || len(hosts) > 0 {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	z := &record{Zone: Zone{ID: uuid.New(), Name: "Cloud storage", Kind: KindObjectStore, CreatedBy: by, Settings: settings}, secrets: sealed}
	if z.zoneKey, err = m.Seal.seal(key); err != nil {
		return err
	}
	check, err := m.Seal.connection(z)
	if err != nil {
		return err
	}
	if err := m.take(ctx, check, z.ID); err != nil {
		return err
	}
	err = m.inTx(ctx, func(tx *sql.Tx) error {
		if err := insertZone(ctx, tx, z); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM storage_connection`)
		return err
	})
	if err == nil {
		slog.InfoContext(ctx, "the connected object store is a storage zone now", "component", "storage", "zone_id", z.ID)
	}
	return err
}

// ConfinedRepositories lists the repositories whose files may not leave their
// zone, for tools that copy files.
func ConfinedRepositories(ctx context.Context, db *sql.DB) (map[uuid.UUID]string, error) {
	rows, err := db.QueryContext(database.WithSystemScope(ctx), `SELECT r.repository_id, r.name FROM repositories r
		JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, $1) WHERE z.confined`, DefaultID)
	if err != nil {
		return nil, fmt.Errorf("list the confined repositories: %w", err)
	}
	defer rows.Close()
	out := map[uuid.UUID]string{}
	for rows.Next() {
		var id uuid.UUID
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// DiskRoots are the folders of the disk zone under the given storage paths,
// for the backup.
func DiskRoots(paths ...string) (out []string) {
	for _, p := range paths {
		if dir := filepath.Join(p, "disk-zone"); !slices.Contains(out, dir) {
			out = append(out, dir)
		}
	}
	return out
}

// Confined reports whether the files of a repository may not leave their zone.
// If it cannot be found out, they may not.
func (m *Manager) Confined(ctx context.Context, tenantID, repositoryID uuid.UUID) bool {
	var confined bool
	err := m.DB.QueryRowContext(database.WithTenantScope(ctx, tenantID), `SELECT z.confined FROM repositories r
		JOIN storage_zones z ON z.zone_id = COALESCE(r.zone_id, $3) WHERE r.tenant_id = $1 AND r.repository_id = $2`, tenantID, repositoryID, DefaultID).Scan(&confined)
	return err != nil || confined
}
