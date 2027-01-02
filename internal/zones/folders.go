package zones

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// Folder is a folder that the server's administrator has approved in the
// server settings. Nobody can enter a path in the app.
type Folder struct{ Name, Path string }

// zoneFolderPrefix starts the name of the folder that a zone has in an approved
// folder. It is created with the zone and never again: where it is missing, the
// drive is not mounted (see storage.ErrNotMounted).
const zoneFolderPrefix = "securestor-zone-"

func (m *Manager) folderNames() []string {
	out := []string{}
	for _, f := range m.Folders {
		out = append(out, f.Name)
	}
	return out
}

func (m *Manager) folderPath(z *record) (string, error) {
	return pathOfZone(m.Folders, z.Settings.Folder, z.ID)
}

func pathOfZone(folders []Folder, name string, id uuid.UUID) (string, error) {
	for _, f := range folders {
		if f.Name == name {
			return filepath.Join(f.Path, zoneFolderPrefix+id.String()), nil
		}
	}
	return "", &notApproved{name}
}

type notApproved struct{ folder string }

func (n *notApproved) Error() string {
	return fmt.Sprintf("STORAGE_ZONE_DIRS of this server has no folder %q", n.folder)
}

func (m *Manager) folderStore(z *record) (*storage.BlobStorage, error) {
	dir, err := m.folderPath(z)
	if err != nil {
		return nil, err
	}
	if m.FolderStore == nil {
		return nil, errors.New("this server cannot use folders")
	}
	return m.FolderStore(dir)
}

// within runs fn, but waits no longer than ctx: a network drive whose server
// is gone can block for a long time.
func within(ctx context.Context, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("%w: the drive does not answer", storage.ErrUnavailable)
	}
}

// unseenZones lists the folder zones that this server cannot use.
func (m *Manager) unseenZones(ctx context.Context) ([]string, error) {
	rows, err := m.DB.QueryContext(ctx, `SELECT `+zoneColumns+` FROM storage_zones WHERE kind = 'folder'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []*record
	for rows.Next() {
		z, err := scanZone(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, z)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	out := []string{}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for _, z := range all {
		if err := within(ctx, func() error {
			p, err := m.openZone(ctx, z)
			if err != nil {
				return err
			}
			return p.own.Here()
		}); err != nil {
			out = append(out, z.ID.String())
		}
	}
	return out, nil
}

// hosts runs a query that returns the names of servers.
func (m *Manager) hosts(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := m.DB.QueryContext(database.WithSystemScope(ctx), query, args...)
	if err != nil {
		return nil, fmt.Errorf("list the servers: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out = append(out, host)
	}
	return out, rows.Err()
}

const runningServers = `FROM cluster_nodes n LEFT JOIN storage_servers s ON s.node_id = n.node_id
	WHERE n.last_heartbeat > now() - $1 * interval '1 second'`

// serversWithout lists the running servers on which the folder is not approved.
func (m *Manager) serversWithout(ctx context.Context, folder string) ([]string, error) {
	return m.hosts(ctx, `SELECT n.hostname `+runningServers+` AND NOT COALESCE($2 = ANY (s.folders), false) ORDER BY 1`, m.serverGone(), folder)
}

// serversNotSeeing lists the running servers that cannot use a folder zone.
func (m *Manager) serversNotSeeing(ctx context.Context, zoneID uuid.UUID) ([]string, error) {
	return m.hosts(ctx, `SELECT n.hostname `+runningServers+` AND $2 = ANY (s.unseen_zones) ORDER BY 1`, m.serverGone(), zoneID)
}

func device(path string) (uint64, bool) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true //nolint:unconvert // its type depends on the system
}

// FolderInfo describes an approved folder on this server.
type FolderInfo struct {
	Name string `json:"name"`
	// State: free, used (by a zone), missing (not there on this server)
	State string `json:"state"`
	// SameDisk: it is on the server's own disk, so probably nothing is mounted
	SameDisk bool `json:"same_disk"`
}

// ListFolders describes the approved folders.
func (m *Manager) ListFolders(ctx context.Context) ([]FolderInfo, error) {
	rows, err := m.DB.QueryContext(database.WithSystemScope(ctx), `SELECT settings->>'folder' FROM storage_zones WHERE kind = 'folder'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	used := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		used[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out := make([]FolderInfo, 0, len(m.Folders))
	for _, f := range m.Folders {
		info := FolderInfo{Name: f.Name, State: "free"}
		var same bool
		if err := within(ctx, func() error {
			dev, ok := device(f.Path)
			if !ok {
				return fs.ErrNotExist
			}
			own, ok := device(m.DiskDir)
			same = ok && own == dev
			return nil
		}); err != nil {
			info.State = "missing"
		} else {
			info.SameDisk = same
		}
		if used[f.Name] {
			info.State = "used"
		}
		out = append(out, info)
	}
	return out, nil
}

// prepareFolder creates the folder of a new zone.
func (m *Manager) prepareFolder(ctx context.Context, z *record) (undo func(), err error) {
	if !slices.Contains(m.folderNames(), z.Settings.Folder) {
		return nil, refuse("Choose one of the folders that the server's administrator has approved (STORAGE_ZONE_DIRS).")
	}
	hosts, err := m.serversWithout(ctx, z.Settings.Folder)
	if err != nil {
		return nil, err
	}
	if len(hosts) > 0 {
		return nil, refuse("The folder %q has to be approved on every server (STORAGE_ZONE_DIRS). Missing on: %s. If you have just changed or stopped the server, wait two minutes.", z.Settings.Folder, strings.Join(hosts, ", "))
	}
	dir, err := m.folderPath(z)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := within(ctx, func() error {
		if err := os.Mkdir(dir, 0o755); err != nil { // not MkdirAll: the drive has to be there
			return err
		}
		probe, err := os.CreateTemp(dir, ".check-*")
		if err != nil {
			return err
		}
		_, err = probe.WriteString("SecureStor can write here")
		err = errors.Join(err, probe.Sync(), probe.Close())
		return errors.Join(err, os.Remove(probe.Name()))
	}); err != nil {
		os.Remove(dir)
		slog.WarnContext(ctx, "a folder cannot be used for a storage zone", "component", "storage", "folder", z.Settings.Folder, "error", err)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil, refuse("The folder %q is not there on this server. Is the drive mounted?", z.Settings.Folder)
		case errors.Is(err, fs.ErrPermission):
			return nil, refuse("SecureStor may not write to the folder %q. Let the user of the server write there.", z.Settings.Folder)
		}
		return nil, refuse("The folder %q cannot be used: %v", z.Settings.Folder, err)
	}
	return func() { os.Remove(dir) }, nil
}

// removeFolder removes the folder of a deleted zone. Only empty folders are
// removed: no zone has files left when it is deleted, so whatever is there
// belongs to somebody else.
func (m *Manager) removeFolder(ctx context.Context, z *record) {
	dir, err := m.folderPath(z)
	if err == nil {
		var dirs []string
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				dirs = append(dirs, path)
			}
			return err
		})
		for _, d := range slices.Backward(dirs) {
			if rerr := os.Remove(d); err == nil {
				err = rerr
			}
		}
	}
	if err != nil {
		slog.WarnContext(ctx, "the folder of a deleted storage zone is still there", "component", "storage", "folder", z.Settings.Folder, "zone_id", z.ID, "error", err)
	}
}

// BackupFolder is the folder of a zone, for the backup.
type BackupFolder struct {
	Name, Path string
	Zone       uuid.UUID
}

// BackupFolders lists the folders of the zones that belong in the backup. It is
// an error if one is not there: the backup would be incomplete without a word.
func BackupFolders(ctx context.Context, db *sql.DB, folders []Folder) ([]BackupFolder, error) {
	rows, err := db.QueryContext(database.WithSystemScope(ctx), `SELECT zone_id, name, settings->>'folder' FROM storage_zones
		WHERE kind = 'folder' AND in_backup ORDER BY zone_id`)
	var pe *pq.Error
	if errors.As(err, &pe) && (pe.Code == "42P01" || pe.Code == "42703") {
		return nil, nil // the database of an older version: no such zones
	}
	if err != nil {
		return nil, fmt.Errorf("list the storage zones in folders: %w", err)
	}
	defer rows.Close()
	var out []BackupFolder
	for rows.Next() {
		var id uuid.UUID
		var name, folder string
		if err := rows.Scan(&id, &name, &folder); err != nil {
			return nil, err
		}
		dir, err := pathOfZone(folders, folder, id)
		if err == nil {
			_, err = os.Stat(dir)
		}
		if err != nil {
			return nil, fmt.Errorf("the storage zone %q cannot be backed up from this server: %w. Mount its drive, or leave the zone out of the backup in Platform Admin > Storage", name, err)
		}
		out = append(out, BackupFolder{"folder-" + folder + "-" + id.String(), dir, id})
	}
	return out, rows.Err()
}

// FolderOfBackup is where the files of a zone in a backup belong on this
// server. ok is false if the name is not of such a zone.
func FolderOfBackup(folders []Folder, name string) (path string, ok bool, err error) {
	rest, ok := strings.CutPrefix(name, "folder-")
	if !ok || len(rest) < 38 {
		return "", false, nil
	}
	folder, idText := rest[:len(rest)-37], rest[len(rest)-36:]
	id, err := uuid.Parse(idText)
	if err != nil {
		return "", false, nil
	}
	path, err = pathOfZone(folders, folder, id)
	return path, true, err
}
