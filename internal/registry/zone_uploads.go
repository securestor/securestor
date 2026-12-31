package registry

import (
	"context"
	"io"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/storage"
)

// ZoneStaging keeps unfinished uploads in storage zones (zones.Manager).
type ZoneStaging interface {
	// Active reports whether there are zones to choose from.
	Active(ctx context.Context) (bool, error)
	Staging(tenantID, repositoryID uuid.UUID) storage.ObjectStore
	FindStaged(ctx context.Context, key string) (tenantID, repositoryID uuid.UUID, ok bool, err error)
}

// ZoneUploads stages uploads in the storage zone of their repository, so that
// no part of a file is anywhere else. Without zones they are staged as before.
type ZoneUploads struct {
	Zones     ZoneStaging
	Otherwise UploadStore // nil: Dir
	Dir       string
	Sealer    Sealer
}

func (z ZoneUploads) otherwise() UploadStore {
	if z.Otherwise != nil {
		return z.Otherwise
	}
	return DirUploads{Dir: z.Dir}
}

func (z ZoneUploads) in(tenantID, repositoryID uuid.UUID) UploadStore {
	return ObjectUploads{Store: z.Zones.Staging(tenantID, repositoryID), Sealer: z.Sealer}
}

// of returns where an upload was begun.
func (z ZoneUploads) of(ctx context.Context, id string) (UploadStore, error) {
	tenantID, repositoryID, ok, err := z.Zones.FindStaged(ctx, ObjectUploads{}.prefix(id)+"session.json")
	if err != nil {
		return nil, err
	}
	if ok {
		return z.in(tenantID, repositoryID), nil
	}
	return z.otherwise(), nil
}

func (z ZoneUploads) Create(ctx context.Context, id string, sess uploadSession) error {
	on, err := z.Zones.Active(ctx)
	if err != nil {
		return err
	}
	if on {
		return z.in(sess.TenantID, sess.RepoID).Create(ctx, id, sess)
	}
	return z.otherwise().Create(ctx, id, sess)
}

func (z ZoneUploads) Load(ctx context.Context, id string) (uploadSession, int64, error) {
	u, err := z.of(ctx, id)
	if err != nil {
		return uploadSession{}, 0, err
	}
	return u.Load(ctx, id)
}

func (z ZoneUploads) Append(ctx context.Context, id string, sess uploadSession, offset int64, r io.Reader) (int64, error) {
	u, err := z.of(ctx, id)
	if err != nil {
		return 0, err
	}
	return u.Append(ctx, id, sess, offset, r)
}

func (z ZoneUploads) Open(ctx context.Context, id string, sess uploadSession) (io.ReadCloser, error) {
	u, err := z.of(ctx, id)
	if err != nil {
		return nil, err
	}
	return u.Open(ctx, id, sess)
}

func (z ZoneUploads) Remove(ctx context.Context, id string) {
	if u, err := z.of(ctx, id); err == nil {
		u.Remove(ctx, id)
	}
}
