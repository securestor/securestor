package registry

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/database"
	"github.com/securestor/securestor/internal/deb"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/publicurl"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/rpm"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/virtualrepo"
)

// ErrNotFound is returned by Backend lookups that find nothing.
var ErrNotFound = errors.New("not found")

// ErrExists is returned by Backend.CreateArtifact for a name and version already published.
var ErrExists = errors.New("already exists")

// Backend is the storage the registries run on. Blob ids are scoped to a repository.
type Backend interface {
	Repository(ctx context.Context, tenantID uuid.UUID, name string) (*models.Repository, error)

	// PutBlob streams r into storage, replacing any blob with this id.
	PutBlob(ctx context.Context, repo *models.Repository, id string, r io.Reader) error
	// OpenBlob opens a stored blob (ErrNotFound if there is none).
	OpenBlob(ctx context.Context, repo *models.Repository, id string) (Blob, error)

	FindArtifact(ctx context.Context, repo *models.Repository, name, version string) (*models.Artifact, error)
	// ListArtifacts lists artifacts named name in repo, oldest first (all when name is "").
	ListArtifacts(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error)
	// ListRecords is ListArtifacts without tags, scan results and encryption keys: enough for
	// an index, and one query however many there are.
	ListRecords(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error)
	// ListNames lists the distinct artifact names in repo that start with prefix.
	ListNames(ctx context.Context, repo *models.Repository, prefix string) ([]string, error)
	// ImagesUsingBlob lists the image manifests in repo whose config or
	// layers include the blob with this digest.
	ImagesUsingBlob(ctx context.Context, repo *models.Repository, digest string) ([]*models.Artifact, error)
	// SaveArtifact creates the artifact or updates the one with the same repo, name and version.
	SaveArtifact(ctx context.Context, a *models.Artifact) error
	// CreateArtifact creates the artifact, or returns ErrExists if the repo has that name and
	// version. Of several concurrent calls exactly one succeeds.
	CreateArtifact(ctx context.Context, a *models.Artifact) error
	// SetModelFormat records that the artifact is an AI model, unless its content changed meanwhile.
	SetModelFormat(ctx context.Context, a *models.Artifact, format string) error
	// DeleteBlob removes a stored blob.
	DeleteBlob(ctx context.Context, repo *models.Repository, id string) error
	// DeleteArtifact deletes the record; content no other one uses is removed later.
	DeleteArtifact(ctx context.Context, a *models.Artifact) error
	// HoldBlobs postpones the removal of blobs a push is about to use, and
	// returns those that were to be removed. With erasures also the ones an
	// erasure request waits for.
	HoldBlobs(ctx context.Context, repo *models.Repository, ids []string, erasures bool) ([]string, error)
	// RemoveIfUnused has a blob that was just stored removed in some days, unless an artifact uses
	// it by then.
	RemoveIfUnused(ctx context.Context, repo *models.Repository, id string) error
}

// Blob is an open stored blob.
type Blob interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// Service holds what the protocol handlers share.
type Service struct {
	Backend Backend
	Auth    Authenticator
	// Gate, if set, can veto serving an artifact (download policy).
	Gate func(ctx context.Context, a *models.Artifact) error
	// Scan, if set, is told about each newly stored artifact; it should return
	// quickly and scan in the background.
	Scan func(a *models.Artifact)
	// MaxBlobBytes caps a single upload (Docker layer, npm tarball, Python file).
	MaxBlobBytes int64
	// UploadDir stages monolithic Docker uploads (one request) and, unless
	// Uploads is set, chunked ones.
	UploadDir string
	// Uploads, if set, stages chunked Docker uploads where every replica can
	// reach them (ObjectUploads); otherwise they go to UploadDir.
	Uploads UploadStore
	// Sealer, if set, encrypts every stored blob at rest with the tenant's keys.
	Sealer Sealer
	// OpenUpload, if set, opens artifacts that the REST upload API encrypted:
	// it keeps the key with the artifact, not with the blob as Sealer does.
	OpenUpload func(ctx context.Context, a *models.Artifact) (Blob, error)
	// RefuseWrites, if non-empty, rejects pushes with this message
	// (for example when per-artifact encryption is enforced).
	RefuseWrites string
	// WriteGate, if set, can veto any push for the tenant, for example when
	// the installation's license has expired or a licensed limit is reached.
	WriteGate func(ctx context.Context, tenantID uuid.UUID) error
	// TenantStatus, if set, returns a tenant's lifecycle status. The clients of a suspended
	// tenant are refused, and those of one that is to be deleted can only read.
	TenantStatus func(ctx context.Context, tenantID uuid.UUID) (string, error)
	// Audit, if set, records pushes, deletes and refused writes.
	Audit func(ctx context.Context, ev AuditEvent)
	// Remote, if set, serves reads on remote repositories (see remote.go).
	Remote RemoteReader
	// Permissions, if set, applies per-repository permissions (repoaccess).
	Permissions RepoPermissions
	// Virtual, if set, resolves virtual repositories (virtualrepo); the
	// Backend must then be wrapped with WithVirtual.
	Virtual VirtualMembers
	// SigningKeys keeps the keys that sign package indexes (APT and RPM).
	SigningKeys SigningKeyStore
	// RPMEntries, if set, keeps what the indexes say about RPM packages.
	RPMEntries RPMIndexEntries
	// DownloadKey signs the short-lived addresses of Terraform modules. All replicas have the same.
	DownloadKey []byte
	// StageViews, if set, limits virtual repositories that are stage views
	// to the artifacts of builds that reached their stage (promotion).
	StageViews StageViews

	// Lock, if set, waits until no other replica holds the lock with this name. The caller must
	// release it.
	Lock func(ctx context.Context, name string) (release func(), err error)

	referrersEnabled atomic.Bool
	signers          sync.Map // repository ID to *openpgp.Entity
	aptIndexes       indexCache[*deb.Index]
	rpmIndexes       indexCache[*rpm.Index]
	distroPublishing sync.Mutex
	conanMetadata    sync.Mutex // one change of a stored Conan package at a time
	hfChanging       sync.Mutex // one new commit, branch or tag of a model at a time
	hfRecent         struct {
		sync.Mutex
		list []hfCached
	}
}

func (s *Service) maxBlob() int64 {
	if s.MaxBlobBytes > 0 {
		return s.MaxBlobBytes
	}
	return 1 << 30
}

// access authenticates the request and resolves a repository of the given
// format in the caller's tenant. It returns an HTTP status and message on failure.
func (s *Service) access(c *gin.Context, repoName, format string, write bool) (*Principal, *models.Repository, int, string) {
	// A request is checked once, even when a handler asks again.
	key := fmt.Sprintf("registry.access|%s|%s|%t", format, repoName, write)
	if v, ok := c.Get(key); ok {
		if r, ok := v.(accessResult); ok {
			return r.p, r.repo, r.status, r.msg
		}
	}
	p, repo, status, msg := s.checkAccess(c, repoName, format, write)
	c.Set(key, accessResult{p, repo, status, msg})
	return p, repo, status, msg
}

type accessResult struct {
	p      *Principal
	repo   *models.Repository
	status int
	msg    string
}

// authenticate checks the client's credentials and that its tenant may use the registries. It
// returns an HTTP status and message on failure, and the principal if the credentials are valid.
// Nothing else in this package may call Auth: it would let in clients of a suspended tenant.
func (s *Service) authenticate(r *http.Request, write bool) (*Principal, int, string) {
	p, err := s.Auth.Authenticate(r)
	if err != nil {
		return nil, http.StatusUnauthorized, "authentication required"
	}
	if s.TenantStatus == nil || p.SuperAdmin { // platform operators are never blocked, as in the API
		return p, 0, ""
	}
	status, err := s.TenantStatus(r.Context(), p.TenantID)
	switch {
	case err != nil:
		slog.ErrorContext(r.Context(), "tenant status lookup failed, refusing registry request", "component", "registry", "tenant_id", p.TenantID, "error", err)
		return p, http.StatusServiceUnavailable, "could not check the status of your organization, try again"
	case status == "suspended":
		return p, http.StatusForbidden, "your organization is suspended; contact your platform administrator"
	case status == "pending_deletion" && write:
		return p, http.StatusForbidden, "your organization is scheduled for deletion and is read-only"
	}
	return p, 0, ""
}

func (s *Service) checkAccess(c *gin.Context, repoName, format string, write bool) (*Principal, *models.Repository, int, string) {
	p, status, msg := s.authenticate(c.Request, write)
	if p == nil {
		return nil, nil, status, msg
	}
	// Everything after this reads and writes the client's tenant only
	c.Request = c.Request.WithContext(database.WithTenantScope(c.Request.Context(), p.TenantID))
	if status != 0 {
		if write {
			s.audit(c, p, "registry.denied", format, nil, nil, false, msg+" ("+repoName+")")
		}
		return p, nil, status, msg
	}
	if write && !p.CanWrite() {
		s.audit(c, p, "registry.denied", format, nil, nil, false, "credentials do not allow publishing ("+repoName+")")
		return p, nil, http.StatusForbidden, "credentials do not allow publishing (needs artifacts:write)"
	}
	if !write && !p.CanRead() {
		return p, nil, http.StatusForbidden, "credentials do not allow reading (needs artifacts:read)"
	}
	repo, err := s.Backend.Repository(c.Request.Context(), p.TenantID, repoName)
	notFound := fmt.Sprintf("%s repository %q not found", format, repoName)
	if err != nil || !strings.EqualFold(repo.Type, format) {
		return p, nil, http.StatusNotFound, notFound
	}
	// Per-repository permissions: a restricted repository the caller has no
	// grant on does not exist for them.
	need := repoaccess.Read
	if write {
		need = repoaccess.Write
	}
	if virtualrepo.IsVirtual(repo) {
		need = repoaccess.Read // a push is checked against the deploy repository below
	}
	if st := s.permit(c.Request.Context(), p, repo.ID, need); st != 0 {
		return p, nil, st, map[int]string{
			http.StatusNotFound:           notFound,
			http.StatusForbidden:          "you need write access to repository " + repoName,
			http.StatusServiceUnavailable: "could not check repository permissions, try again",
		}[st]
	}
	if virtualrepo.IsVirtual(repo) {
		if s.Virtual == nil {
			return p, nil, http.StatusNotFound, notFound
		}
		if !write {
			if err := s.resolveVirtual(c, p, repo); err != nil {
				return p, nil, http.StatusServiceUnavailable, "could not resolve virtual repository " + repoName
			}
			return p, repo, 0, ""
		}
		// A push to a virtual repository goes to its deploy repository
		_, deploy, err := s.Virtual.Members(c.Request.Context(), p.TenantID, repo.ID)
		if err != nil {
			return p, nil, http.StatusServiceUnavailable, "could not resolve virtual repository " + repoName
		}
		if deploy == nil {
			return p, nil, http.StatusMethodNotAllowed, "repository " + repoName + " is a virtual repository without a deploy repository: push to one of its members"
		}
		if st := s.permit(c.Request.Context(), p, deploy.ID, repoaccess.Write); st != 0 {
			return p, nil, http.StatusForbidden, "you need write access to " + deploy.Name + ", the deploy repository of " + repoName
		}
		repo = deploy
	}
	if write {
		if IsRemote(repo) || virtualrepo.IsVirtual(repo) {
			return p, nil, http.StatusMethodNotAllowed, "repository " + repoName + " is a remote repository: it reads from " + repo.RemoteURL + " and cannot be pushed to"
		}
		if s.RefuseWrites != "" {
			return p, nil, http.StatusForbidden, s.RefuseWrites
		}
		if s.WriteGate != nil {
			if err := s.WriteGate(c.Request.Context(), p.TenantID); err != nil {
				return p, nil, http.StatusForbidden, err.Error()
			}
		}
	}
	return p, repo, 0, ""
}

// checkDownload applies the download policy.
func (s *Service) checkDownload(ctx context.Context, a *models.Artifact) error {
	if s.Gate == nil {
		return nil
	}
	return s.Gate(ctx, a)
}

func (s *Service) scan(a *models.Artifact) {
	if s.Scan != nil {
		s.Scan(a)
	}
}

// newArtifact builds an artifact record for registry content.
func (s *Service) newArtifact(p *Principal, repo *models.Repository, name, version string, size int64, checksum, storageID string, meta map[string]interface{}) *models.Artifact {
	uploader := p.UserID.String()
	if meta == nil {
		meta = map[string]interface{}{}
	}
	meta["storage_type"] = "erasure_coded"
	meta["storage_id"] = storageID
	meta["registry"] = "native"
	meta[contentEncrypted] = s.Sealer != nil
	return &models.Artifact{
		Name:         name,
		Version:      version,
		Type:         repo.Type,
		RepositoryID: repo.ID,
		TenantID:     repo.TenantID,
		Size:         size,
		Checksum:     checksum,
		UploadedBy:   &uploader,
		Metadata:     meta,
	}
}

// publish records a new, immutable package version whose content is stored as storageID. If it
// cannot, the content is removed again; ErrExists means the version is already published.
func (s *Service) publish(ctx context.Context, repo *models.Repository, a *models.Artifact, storageID string) error {
	err := s.Backend.CreateArtifact(ctx, a)
	if err != nil {
		if derr := s.Backend.DeleteBlob(context.WithoutCancel(ctx), repo, storageID); derr != nil {
			slog.WarnContext(ctx, "content of a refused publish was not removed", "component", "registry",
				"repository_id", repo.ID, "storage_id", storageID, "error", derr)
		}
	}
	return err
}

// replace points the existing record at new content, stored as storageID, and
// removes the content it had. If that is refused, the new content is removed;
// after another error it stays, since the record may point to it already.
func (s *Service) replace(ctx context.Context, repo *models.Repository, a, old *models.Artifact, storageID string) error {
	oldID, _ := old.Metadata["storage_id"].(string)
	err := s.Backend.SaveArtifact(ctx, a)
	unused := oldID
	switch {
	case errors.Is(err, repository.ErrUnderLegalHold), errors.Is(err, repository.ErrPromoted), errors.Is(err, repository.ErrReleased), errors.Is(err, repository.ErrSameFile):
		unused = storageID
	case err != nil:
		unused = ""
	}
	if unused != "" {
		if derr := s.Backend.DeleteBlob(context.WithoutCancel(ctx), repo, unused); derr != nil {
			slog.WarnContext(ctx, "replaced content was not removed", "component", "registry",
				"repository_id", repo.ID, "storage_id", unused, "error", derr)
		}
	}
	return err
}

// textError ends a request with a plain-text message, which may repeat names
// from the request. http.Error sets the content type before the headers are
// sent; without one, the server guesses it from the message, which can be HTML.
func textError(c *gin.Context, status int, msg string) {
	c.Abort()
	http.Error(c.Writer, msg, status)
}

// openArtifact opens an artifact's stored content for streaming.
func (s *Service) openArtifact(ctx context.Context, repo *models.Repository, a *models.Artifact) (*plainBlob, error) {
	if a.Encrypted { // uploaded through the REST API
		if s.OpenUpload == nil {
			return nil, errors.New("encrypted uploads are not served by the native registry")
		}
		b, err := s.OpenUpload(ctx, a)
		if err != nil {
			return nil, err
		}
		return &plainBlob{ReaderAt: b, size: b.Size(), closer: b}, nil
	}
	id, _ := a.Metadata["storage_id"].(string)
	if id == "" {
		return nil, ErrNotFound
	}
	// Read from the repository that holds the artifact (a member, when repo is virtual)
	if a.RepositoryID != uuid.Nil && a.RepositoryID != repo.ID {
		holder := *repo
		holder.ID, holder.RepositoryType, holder.RemoteURL = a.RepositoryID, "local", ""
		repo = &holder
	}
	return s.openBlob(ctx, repo, id)
}

// serveBlob streams a blob, answering Range and HEAD requests.
func serveBlob(c *gin.Context, name, contentType string, b *plainBlob) {
	c.Header("Content-Type", contentType)
	http.ServeContent(c.Writer, c.Request, name, time.Time{}, b.Reader())
}

// ---------------------------------------------------------------------------
// Database + erasure-coded storage backend

// SQLBackend is the production Backend.
type SQLBackend struct {
	DB           *sql.DB
	Repositories *service.RepositoryService
	Artifacts    *service.ArtifactService
	Blobs        *storage.BlobStorage
}

// Repository implements Backend.
func (b *SQLBackend) Repository(ctx context.Context, tenantID uuid.UUID, name string) (*models.Repository, error) {
	repos, err := b.Repositories.ListByTenant(tenantID)
	if err != nil {
		return nil, err
	}
	for i := range repos {
		if repos[i].Name == name && repos[i].TenantID == tenantID {
			return &repos[i], nil
		}
	}
	return nil, ErrNotFound
}

// PutBlob implements Backend.
func (b *SQLBackend) PutBlob(ctx context.Context, repo *models.Repository, id string, r io.Reader) error {
	_, err := b.Blobs.Put(ctx, repo.TenantID.String(), repo.ID.String(), id, r)
	return err
}

// OpenBlob implements Backend.
func (b *SQLBackend) OpenBlob(ctx context.Context, repo *models.Repository, id string) (Blob, error) {
	obj, err := b.Blobs.Open(ctx, repo.TenantID.String(), repo.ID.String(), id)
	if err != nil {
		if errors.Is(err, storage.ErrBlobNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return obj, nil
}

// FindArtifact implements Backend.
func (b *SQLBackend) FindArtifact(ctx context.Context, repo *models.Repository, name, version string) (*models.Artifact, error) {
	var id uuid.UUID
	err := b.DB.QueryRowContext(ctx, `
		SELECT artifact_id FROM artifacts
		WHERE repository_id = $1 AND tenant_id = $2 AND name = $3 AND version = $4
		LIMIT 1`, repo.ID, repo.TenantID, name, version).Scan(&id)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return b.Artifacts.GetByID(id)
}

// ListArtifacts implements Backend.
func (b *SQLBackend) ListArtifacts(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	rows, err := b.DB.QueryContext(ctx, `
		SELECT artifact_id FROM artifacts
		WHERE repository_id = $1 AND tenant_id = $2 AND ($3 = '' OR name = $3)
		ORDER BY uploaded_at, artifact_id`, repo.ID, repo.TenantID, name)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]*models.Artifact, 0, len(ids))
	for _, id := range ids {
		a, err := b.Artifacts.GetByID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// ListRecords implements Backend.
func (b *SQLBackend) ListRecords(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	rows, err := b.DB.QueryContext(ctx, `
		SELECT artifact_id, name, version, type, size, checksum, uploaded_at, metadata FROM artifacts
		WHERE repository_id = $1 AND tenant_id = $2 AND ($3 = '' OR name = $3)
		ORDER BY uploaded_at, artifact_id`, repo.ID, repo.TenantID, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*models.Artifact
	for rows.Next() {
		a := &models.Artifact{TenantID: repo.TenantID, RepositoryID: repo.ID, Repository: repo.Name}
		var meta []byte
		if err := rows.Scan(&a.ID, &a.Name, &a.Version, &a.Type, &a.Size, &a.Checksum, &a.UploadedAt, &meta); err != nil {
			return nil, err
		}
		if len(meta) > 0 {
			if err := json.Unmarshal(meta, &a.Metadata); err != nil {
				return nil, fmt.Errorf("metadata of artifact %s: %w", a.ID, err)
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ImagesUsingBlob implements Backend. The containment query uses the GIN
// index on artifacts.metadata.
func (b *SQLBackend) ImagesUsingBlob(ctx context.Context, repo *models.Repository, digest string) ([]*models.Artifact, error) {
	rows, err := b.DB.QueryContext(ctx, `
		SELECT artifact_id FROM artifacts
		WHERE repository_id = $1 AND tenant_id = $2
		  AND metadata @> jsonb_build_object('layer_digests', jsonb_build_array($3::text))`,
		repo.ID, repo.TenantID, digest)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*models.Artifact, 0, len(ids))
	for _, id := range ids {
		a, err := b.Artifacts.GetByID(id)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// ListNames implements Backend.
func (b *SQLBackend) ListNames(ctx context.Context, repo *models.Repository, prefix string) ([]string, error) {
	rows, err := b.DB.QueryContext(ctx, `
		SELECT DISTINCT name FROM artifacts
		WHERE repository_id = $1 AND tenant_id = $2 AND starts_with(name, $3)
		ORDER BY name`, repo.ID, repo.TenantID, prefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	return names, rows.Err()
}

// SaveArtifact implements Backend.
func (b *SQLBackend) SaveArtifact(ctx context.Context, a *models.Artifact) error {
	return b.Artifacts.Create(a)
}

// CreateArtifact implements Backend.
func (b *SQLBackend) CreateArtifact(ctx context.Context, a *models.Artifact) error {
	err := b.Artifacts.CreateNew(a)
	if errors.Is(err, repository.ErrArtifactExists) {
		return ErrExists
	}
	return err
}

// DeleteBlob implements Backend.
func (b *SQLBackend) DeleteBlob(ctx context.Context, repo *models.Repository, id string) error {
	return b.Blobs.DeleteArtifact(ctx, repo.TenantID.String(), repo.ID.String(), id)
}

// DeleteArtifact implements Backend.
func (b *SQLBackend) DeleteArtifact(ctx context.Context, a *models.Artifact) error {
	return b.Artifacts.DeleteByTenant(a.ID, a.TenantID)
}

// SetModelFormat implements Backend.
func (b *SQLBackend) SetModelFormat(ctx context.Context, a *models.Artifact, format string) error {
	_, err := b.DB.ExecContext(ctx, `UPDATE artifacts SET metadata = COALESCE(metadata, '{}') || jsonb_build_object($4::text, $5::text)
		WHERE artifact_id = $1 AND tenant_id = $2 AND checksum = $3`, a.ID, a.TenantID, a.Checksum, models.MetaOCIModel, format)
	return err
}

// HoldBlobs implements Backend.
func (b *SQLBackend) HoldBlobs(ctx context.Context, repo *models.Repository, ids []string, erasures bool) ([]string, error) {
	return repository.NewContentDeletionRepository(b.DB).Hold(ctx, repo.TenantID, repo.ID, ids, erasures)
}

// RemoveIfUnused implements Backend.
func (b *SQLBackend) RemoveIfUnused(ctx context.Context, repo *models.Repository, id string) error {
	return repository.NewContentDeletionRepository(b.DB).RemoveIfUnused(ctx, repo.TenantID, repo.ID, id)
}

// Lock takes a lock that all replicas share, for Service.Lock.
func (b *SQLBackend) Lock(ctx context.Context, name string) (release func(), err error) {
	tx, err := b.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('registry:' || $1, 0))`, name); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return func() { _ = tx.Rollback() }, nil // nothing was changed; this ends the lock
}

// ---------------------------------------------------------------------------
// helpers

// externalBase is the scheme://host clients use to reach this server.
func externalBase(c *gin.Context) string {
	if v := publicurl.FromEnv(); v != "" {
		return v
	}
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host
}

// safeFileName accepts a plain file name (no directories, no traversal).
func safeFileName(name string) bool {
	return name != "" && name == filepath.Base(name) && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\\\x00")
}

// readLimited reads r up to limit bytes; it fails if r is larger.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

var errTooLarge = errors.New("upload exceeds the maximum allowed size")
