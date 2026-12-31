package zones

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"strings"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/storage"
)

// stagedPrefix is in front of the storage IDs of unfinished uploads.
const stagedPrefix = "registry-uploads/"

// Staging keeps unfinished uploads in the zone of their repository. Its keys
// are those of one repository, and it is used like an object store.
func (m *Manager) Staging(tenantID, repositoryID uuid.UUID) storage.ObjectStore {
	return staging{m, tenantID, repositoryID}
}

// FindStaged returns the repository for which key was staged.
func (m *Manager) FindStaged(ctx context.Context, key string) (tenantID, repositoryID uuid.UUID, ok bool, err error) {
	// The storage ID is random or a hash, and the caller compares the tenant
	err = m.DB.QueryRowContext(database.WithSystemScope(ctx), `SELECT tenant_id, repository_id FROM blob_locations
		WHERE storage_id = $1 AND storage_id LIKE 'registry-uploads/%' LIMIT 1`, stagedPrefix+key).Scan(&tenantID, &repositoryID)
	if errors.Is(err, sql.ErrNoRows) {
		return uuid.Nil, uuid.Nil, false, nil
	}
	return tenantID, repositoryID, err == nil, err
}

type staging struct {
	m            *Manager
	tenant, repo uuid.UUID
}

func (s staging) key(key string) storage.BlobKey {
	return storage.BlobKey{TenantID: s.tenant.String(), RepositoryID: s.repo.String(), ArtifactID: stagedPrefix + key}
}

func (s staging) String() string { return "the storage zone of the repository" }

func (s staging) Put(ctx context.Context, key string, r io.Reader) error {
	_, _, err := s.m.Put(ctx, s.key(key), r)
	return err
}

func (s staging) Get(ctx context.Context, key string, off, length int64) (io.ReadCloser, error) {
	obj, err := s.m.Open(ctx, s.key(key))
	if err != nil {
		if missing(err) {
			err = errors.Join(storage.ErrObjectNotFound, err)
		}
		return nil, err
	}
	if length < 0 {
		length = max(obj.Size()-off, 0)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.NewSectionReader(obj, off, length), obj}, nil
}

func (s staging) Size(ctx context.Context, key string) (int64, error) {
	meta, err := s.m.Stat(ctx, s.key(key))
	if err != nil {
		if missing(err) {
			err = errors.Join(storage.ErrObjectNotFound, err)
		}
		return 0, err
	}
	return int64(meta.OriginalSize), nil
}

func (s staging) Delete(ctx context.Context, key string) error { return s.m.Delete(ctx, s.key(key)) }

func (s staging) List(ctx context.Context, prefix string, fn func(key string, size int64) error) error {
	rows, err := s.m.DB.QueryContext(database.WithTenantScope(ctx, s.tenant), `SELECT storage_id, size FROM blob_locations
		WHERE tenant_id = $1 AND repository_id = $2 AND starts_with(storage_id, $3) AND storage_id LIKE $4 AND storage_id LIKE 'registry-uploads/%' ORDER BY storage_id COLLATE "C"`,
		s.tenant, s.repo, stagedPrefix+prefix, strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(stagedPrefix+prefix)+"%")
	if err != nil {
		return err
	}
	defer rows.Close()
	type item struct {
		key  string
		size int64
	}
	var all []item
	for rows.Next() {
		var i item
		if err := rows.Scan(&i.key, &i.size); err != nil {
			return err
		}
		all = append(all, i)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for _, i := range all {
		if err := fn(strings.TrimPrefix(i.key, stagedPrefix), i.size); err != nil {
			return err
		}
	}
	return nil
}
