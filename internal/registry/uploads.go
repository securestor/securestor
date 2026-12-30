package registry

// Docker chunked uploads span several requests (POST, PATCH..., PUT). Behind
// a load balancer those requests can reach different replicas, so the staged
// upload must live where every replica sees it. UploadStore keeps it either
// in a local directory (one replica, or a shared ReadWriteMany volume) or in
// the object store that holds the blobs (each PATCH becomes one part object;
// the parts are read back in order when the upload completes).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/storage"
)

var errUploadUnknown = errors.New("upload unknown")

// UploadStore stages chunked Docker uploads.
type UploadStore interface {
	Create(ctx context.Context, id string, sess uploadSession) error
	// Load returns the session and the bytes received so far.
	Load(ctx context.Context, id string) (uploadSession, int64, error)
	// Append adds a chunk that starts at offset (the current size) and returns its length.
	Append(ctx context.Context, id string, sess uploadSession, offset int64, r io.Reader) (int64, error)
	// Open reads the whole staged upload.
	Open(ctx context.Context, id string, sess uploadSession) (io.ReadCloser, error)
	Remove(ctx context.Context, id string)
}

// --- local directory ---------------------------------------------------------

// DirUploads stages uploads as files in a directory.
type DirUploads struct{ Dir string }

// paths returns the files of an upload. They are in Dir whatever the ID is.
func (d DirUploads) paths(id string) (data, meta string) {
	base := filepath.Join(d.Dir, filepath.Clean("/"+id))
	return base + ".data", base + ".json"
}

func (d DirUploads) Create(_ context.Context, id string, sess uploadSession) error {
	if err := os.MkdirAll(d.Dir, 0o700); err != nil {
		return err
	}
	dataPath, metaPath := d.paths(id)
	meta, _ := json.Marshal(sess)
	if err := os.WriteFile(metaPath, meta, 0o600); err != nil {
		return err
	}
	return os.WriteFile(dataPath, nil, 0o600)
}

func (d DirUploads) Load(_ context.Context, id string) (uploadSession, int64, error) {
	dataPath, metaPath := d.paths(id)
	var sess uploadSession
	raw, err := os.ReadFile(metaPath)
	if err != nil || json.Unmarshal(raw, &sess) != nil {
		return sess, 0, errUploadUnknown
	}
	info, err := os.Stat(dataPath)
	if err != nil {
		return sess, 0, errUploadUnknown
	}
	return sess, info.Size(), nil
}

func (d DirUploads) Append(_ context.Context, id string, _ uploadSession, _ int64, r io.Reader) (int64, error) {
	dataPath, _ := d.paths(id)
	f, err := os.OpenFile(dataPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func (d DirUploads) Open(_ context.Context, id string, _ uploadSession) (io.ReadCloser, error) {
	dataPath, _ := d.paths(id)
	return os.Open(dataPath)
}

func (d DirUploads) Remove(_ context.Context, id string) {
	dataPath, metaPath := d.paths(id)
	os.Remove(dataPath)
	os.Remove(metaPath)
}

// --- object store ------------------------------------------------------------

// ObjectUploads stages uploads in an object store under uploads/<id>/.
// Set a lifecycle rule on that prefix (for example, expire after one day) so
// uploads that clients abandon are removed.
//
// With a Sealer every part is encrypted before it leaves the server, like the
// finished file.
type ObjectUploads struct {
	Store  storage.ObjectStore
	Sealer Sealer // nil: encryption is off
}

// A part's name says whether it is encrypted, so an upload that was begun
// before encryption was turned on, or by an earlier version, can be finished.
const (
	plainPart  = "part-"
	sealedPart = "sealed-"
)

func (o ObjectUploads) prefix(id string) string { return "uploads/" + id + "/" }

func (o ObjectUploads) Create(ctx context.Context, id string, sess uploadSession) error {
	meta, _ := json.Marshal(sess)
	return o.Store.Put(ctx, o.prefix(id)+"session.json", strings.NewReader(string(meta)))
}

type uploadPart struct {
	key          string
	offset, size int64 // of the content
	stored       int64 // size of the object
	sealed       bool
}

// parts lists the received chunks in order and checks they are contiguous.
func (o ObjectUploads) parts(ctx context.Context, id string) ([]uploadPart, int64, error) {
	var parts []uploadPart
	err := o.Store.List(ctx, o.prefix(id), func(key string, size int64) error {
		p := uploadPart{key: key, size: size, stored: size}
		name := strings.TrimPrefix(key, o.prefix(id))
		offset, plain := strings.CutPrefix(name, plainPart)
		if !plain {
			if offset, p.sealed = strings.CutPrefix(name, sealedPart); !p.sealed {
				return nil
			}
		}
		var err error
		if p.offset, err = strconv.ParseInt(offset, 10, 64); err != nil {
			return nil
		}
		if p.sealed {
			if p.size, err = encrypt.StreamPlaintextSize(size-sealHeaderSize, encrypt.StreamSegmentSize); err != nil {
				return fmt.Errorf("staged upload: %w", err)
			}
		}
		parts = append(parts, p)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	var size int64
	for _, p := range parts {
		if p.offset != size {
			return nil, 0, fmt.Errorf("upload %s has a gap at byte %d", id, size)
		}
		size += p.size
	}
	return parts, size, nil
}

func (o ObjectUploads) Load(ctx context.Context, id string) (uploadSession, int64, error) {
	var sess uploadSession
	rc, err := o.Store.Get(ctx, o.prefix(id)+"session.json", 0, -1)
	if err != nil {
		return sess, 0, errUploadUnknown
	}
	err = json.NewDecoder(io.LimitReader(rc, 1<<16)).Decode(&sess)
	rc.Close()
	if err != nil {
		return sess, 0, errUploadUnknown
	}
	_, size, err := o.parts(ctx, id)
	if err != nil {
		return sess, 0, err
	}
	return sess, size, nil
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (o ObjectUploads) Append(ctx context.Context, id string, sess uploadSession, offset int64, r io.Reader) (int64, error) {
	cr := &countReader{r: r}
	kind, content := plainPart, io.Reader(cr)
	if o.Sealer != nil {
		sealed, err := o.Sealer.SealStream(ctx, sess.TenantID, cr)
		if err != nil {
			return 0, fmt.Errorf("encrypt: %w", err)
		}
		kind, content = sealedPart, sealed
	}
	// Zero-padded offsets sort in upload order.
	key := fmt.Sprintf("%s%s%020d", o.prefix(id), kind, offset)
	if err := o.Store.Put(ctx, key, content); err != nil {
		_ = o.Store.Delete(context.WithoutCancel(ctx), key)
		return 0, err
	}
	if cr.n == 0 {
		_ = o.Store.Delete(ctx, key) // an empty PATCH or PUT adds nothing
	}
	return cr.n, nil
}

func (o ObjectUploads) Open(ctx context.Context, id string, sess uploadSession) (io.ReadCloser, error) {
	parts, _, err := o.parts(ctx, id)
	if err != nil {
		return nil, err
	}
	return &partsReader{ctx: ctx, store: o.Store, sealer: o.Sealer, tenant: sess.TenantID, parts: parts}, nil
}

func (o ObjectUploads) Remove(ctx context.Context, id string) {
	_ = o.Store.List(ctx, o.prefix(id), func(key string, _ int64) error {
		return o.Store.Delete(ctx, key)
	})
}

// partsReader reads the parts one after another, opening each when needed.
type partsReader struct {
	ctx    context.Context
	store  storage.ObjectStore
	sealer Sealer
	tenant uuid.UUID
	parts  []uploadPart
	cur    io.ReadCloser
}

// open reads the content of one part.
func (p *partsReader) open(part uploadPart) (io.ReadCloser, error) {
	if !part.sealed {
		return p.store.Get(p.ctx, part.key, 0, -1)
	}
	b, err := (&Service{Sealer: p.sealer}).unsealBlob(p.ctx, p.tenant, storage.NewObjectReader(p.ctx, p.store, part.key, part.stored))
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{b.Reader(), b}, nil
}

func (p *partsReader) Read(b []byte) (int, error) {
	for {
		if p.cur == nil {
			if len(p.parts) == 0 {
				return 0, io.EOF
			}
			rc, err := p.open(p.parts[0])
			if err != nil {
				return 0, err
			}
			p.cur, p.parts = rc, p.parts[1:]
		}
		n, err := p.cur.Read(b)
		if err == io.EOF {
			p.cur.Close()
			p.cur = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (p *partsReader) Close() error {
	if p.cur != nil {
		return p.cur.Close()
	}
	return nil
}
