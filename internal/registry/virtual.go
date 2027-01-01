package registry

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/virtualrepo"
)

// RepoPermissions decides per-repository access (repoaccess.Store).
type RepoPermissions interface {
	Check(ctx context.Context, c repoaccess.Caller, repoID uuid.UUID, need repoaccess.Level) (repoaccess.Decision, error)
}

// VirtualMembers resolves a virtual repository's members, in order, and its
// deploy repository (virtualrepo.Store).
type VirtualMembers interface {
	Members(ctx context.Context, tenantID, virtualID uuid.UUID) ([]models.Repository, *models.Repository, error)
}

// StageFilter is what a stage view may serve: artifact IDs, and the digests
// of those artifacts (container manifests).
type StageFilter struct {
	Artifacts map[uuid.UUID]bool
	Digests   map[string]bool
}

// StageViews tells whether a virtual repository is a stage view and, if so,
// what it may serve (promotion.Store).
type StageViews interface {
	ViewFilter(ctx context.Context, tenantID, repositoryID uuid.UUID) (*StageFilter, error)
}

func callerOf(p *Principal) repoaccess.Caller {
	lvl := repoaccess.Read
	if p.RoleMayWrite {
		lvl = repoaccess.Write
	}
	return repoaccess.Caller{UserID: p.UserID, TenantID: p.TenantID, TenantAdmin: p.IsAdmin, RoleLevel: lvl}
}

// permit applies repository permissions: 0 when allowed, else the status
// (404 hides a repository the caller may not see).
func (s *Service) permit(ctx context.Context, p *Principal, repoID uuid.UUID, need repoaccess.Level) int {
	if s.Permissions == nil {
		return 0
	}
	d, err := s.Permissions.Check(ctx, callerOf(p), repoID, need)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	switch d {
	case repoaccess.Hidden:
		return http.StatusNotFound
	case repoaccess.Forbidden:
		return http.StatusForbidden
	}
	return 0
}

type virtualKey struct{ id uuid.UUID }

// resolvedVirtual is a virtual repository's members as one request sees them:
// only those the caller may read, hosted ones first.
type resolvedVirtual struct {
	hosted []*models.Repository
	remote []*models.Repository
	// stage, when set, is the stage view's filter: nothing else is served,
	// and remote members are not used.
	stage *StageFilter
}

func (rv *resolvedVirtual) allows(a *models.Artifact) bool {
	return rv.stage == nil || (a != nil && rv.stage.Artifacts[a.ID])
}

// resolveVirtual loads the members the caller may read into the request.
func (s *Service) resolveVirtual(c *gin.Context, p *Principal, repo *models.Repository) error {
	members, _, err := s.Virtual.Members(c.Request.Context(), p.TenantID, repo.ID)
	if err != nil {
		return err
	}
	var rv resolvedVirtual
	for i := range members {
		m := &members[i]
		if virtualrepo.IsVirtual(m) || m.TenantID != repo.TenantID || m.Type != repo.Type {
			continue
		}
		if s.permit(c.Request.Context(), p, m.ID, repoaccess.Read) != 0 {
			continue // a member the caller may not read is skipped, not an error
		}
		if IsRemote(m) {
			rv.remote = append(rv.remote, m)
		} else {
			rv.hosted = append(rv.hosted, m)
		}
	}
	if s.StageViews != nil {
		f, err := s.StageViews.ViewFilter(c.Request.Context(), p.TenantID, repo.ID)
		if err != nil {
			return err
		}
		if f != nil {
			rv.stage, rv.remote = f, nil // a stage view serves promoted builds only, never the upstream registry
		}
	}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), virtualKey{repo.ID}, &rv))
	return nil
}

func virtualFrom(ctx context.Context, repo *models.Repository) *resolvedVirtual {
	if rv, ok := ctx.Value(virtualKey{repo.ID}).(*resolvedVirtual); ok {
		return rv
	}
	return &resolvedVirtual{} // not resolved for this request: nothing is visible
}

// remoteMember is the remote member a virtual repository falls back to.
func remoteMember(ctx context.Context, repo *models.Repository) *models.Repository {
	if !virtualrepo.IsVirtual(repo) {
		return nil
	}
	if rv := virtualFrom(ctx, repo); len(rv.remote) > 0 {
		return rv.remote[0]
	}
	return nil
}

// remoteFor is the remote repository that answers for a package: repo itself, or the remote member
// of a virtual repository in which no hosted member has the name, so that a public package cannot
// take the place of a private one. It is nil if hosted members answer.
func (s *Service) remoteFor(ctx context.Context, repo *models.Repository, name string) (*models.Repository, error) {
	if IsRemote(repo) {
		return repo, nil
	}
	m := remoteMember(ctx, repo)
	if m == nil {
		return nil, nil
	}
	hosted, err := s.Backend.ListRecords(ctx, repo, name)
	if err != nil || len(hosted) > 0 {
		return nil, err
	}
	return m, nil
}

// WithVirtual makes a Backend resolve virtual repositories: reads search the
// hosted members the request may see, in order; writes never reach a virtual
// repository (access sends pushes to its deploy repository).
func WithVirtual(b Backend) Backend {
	if _, ok := b.(virtualBackend); ok {
		return b
	}
	return virtualBackend{b}
}

// sqlBackend returns the database backend, also when WithVirtual wraps it.
func (s *Service) sqlBackend() (*SQLBackend, bool) {
	b := s.Backend
	if v, ok := b.(virtualBackend); ok {
		b = v.Backend
	}
	sb, ok := b.(*SQLBackend)
	return sb, ok
}

var errNoSQLBackend = errors.New("the SQL backend is required")

type virtualBackend struct{ Backend }

func (v virtualBackend) members(ctx context.Context, repo *models.Repository) ([]*models.Repository, bool) {
	if !virtualrepo.IsVirtual(repo) {
		return nil, false
	}
	return virtualFrom(ctx, repo).hosted, true
}

// blobAllowed: in a stage view, a container blob or manifest is served only
// when it belongs to a promoted image.
func (v virtualBackend) blobAllowed(ctx context.Context, rv *resolvedVirtual, m *models.Repository, id string) (bool, error) {
	if rv.stage == nil {
		return true, nil
	}
	var digest string
	switch {
	case strings.HasPrefix(id, "docker-blob-"):
		digest = "sha256:" + strings.TrimPrefix(id, "docker-blob-")
	case strings.HasPrefix(id, "docker-manifest-"):
		digest = "sha256:" + strings.TrimPrefix(id, "docker-manifest-")
	default:
		return false, nil
	}
	if rv.stage.Digests[digest] {
		return true, nil
	}
	images, err := v.Backend.ImagesUsingBlob(ctx, m, digest)
	if err != nil {
		return false, err
	}
	for _, a := range images {
		if rv.allows(a) {
			return true, nil
		}
	}
	return false, nil
}

func (v virtualBackend) OpenBlob(ctx context.Context, repo *models.Repository, id string) (Blob, error) {
	members, ok := v.members(ctx, repo)
	if !ok {
		return v.Backend.OpenBlob(ctx, repo, id)
	}
	rv := virtualFrom(ctx, repo)
	for _, m := range members {
		if ok, err := v.blobAllowed(ctx, rv, m, id); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		b, err := v.Backend.OpenBlob(ctx, m, id)
		if err == nil {
			return b, nil
		}
		if err != ErrNotFound {
			return nil, err
		}
	}
	return nil, ErrNotFound
}

func (v virtualBackend) FindArtifact(ctx context.Context, repo *models.Repository, name, version string) (*models.Artifact, error) {
	members, ok := v.members(ctx, repo)
	if !ok {
		return v.Backend.FindArtifact(ctx, repo, name, version)
	}
	rv := virtualFrom(ctx, repo)
	for _, m := range members {
		a, err := v.Backend.FindArtifact(ctx, m, name, version)
		if err == nil && !rv.allows(a) {
			continue
		}
		if err == nil {
			return a, nil
		}
		if err != ErrNotFound {
			return nil, err
		}
	}
	return nil, ErrNotFound
}

// ListArtifacts merges the members' artifacts; for a version present in more
// than one member, the earlier member wins.
func (v virtualBackend) ListArtifacts(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	return v.merge(ctx, repo, func(m *models.Repository) ([]*models.Artifact, error) {
		return v.Backend.ListArtifacts(ctx, m, name)
	})
}

func (v virtualBackend) ListRecords(ctx context.Context, repo *models.Repository, name string) ([]*models.Artifact, error) {
	return v.merge(ctx, repo, func(m *models.Repository) ([]*models.Artifact, error) {
		return v.Backend.ListRecords(ctx, m, name)
	})
}

func (v virtualBackend) merge(ctx context.Context, repo *models.Repository, read func(*models.Repository) ([]*models.Artifact, error)) ([]*models.Artifact, error) {
	members, ok := v.members(ctx, repo)
	if !ok {
		return read(repo)
	}
	type nv struct{ n, v string }
	seen := map[nv]bool{}
	var out []*models.Artifact
	rv := virtualFrom(ctx, repo)
	for _, m := range members {
		list, err := read(m)
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			k := nv{a.Name, a.Version}
			if !seen[k] && rv.allows(a) {
				seen[k] = true
				out = append(out, a)
			}
		}
	}
	return out, nil
}

func (v virtualBackend) ListNames(ctx context.Context, repo *models.Repository, prefix string) ([]string, error) {
	members, ok := v.members(ctx, repo)
	if !ok {
		return v.Backend.ListNames(ctx, repo, prefix)
	}
	if virtualFrom(ctx, repo).stage != nil {
		// A stage view lists the names of the artifacts it serves.
		list, err := v.ListArtifacts(ctx, repo, "")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		out := []string{}
		for _, a := range list {
			if !seen[a.Name] && strings.HasPrefix(a.Name, prefix) {
				seen[a.Name] = true
				out = append(out, a.Name)
			}
		}
		return out, nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range members {
		names, err := v.Backend.ListNames(ctx, m, prefix)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

func (v virtualBackend) ImagesUsingBlob(ctx context.Context, repo *models.Repository, digest string) ([]*models.Artifact, error) {
	members, ok := v.members(ctx, repo)
	if !ok {
		return v.Backend.ImagesUsingBlob(ctx, repo, digest)
	}
	var out []*models.Artifact
	rv := virtualFrom(ctx, repo)
	for _, m := range members {
		list, err := v.Backend.ImagesUsingBlob(ctx, m, digest)
		if err != nil {
			return nil, err
		}
		for _, a := range list {
			if rv.allows(a) {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Remote fallback

// notFoundCatcher passes a response through unless its status is 404, which
// it swallows so that the request can be answered by a remote member instead.
type notFoundCatcher struct {
	gin.ResponseWriter
	decided bool
	caught  bool
}

func (w *notFoundCatcher) WriteHeader(code int) {
	if w.decided {
		if !w.caught {
			w.ResponseWriter.WriteHeader(code)
		}
		return
	}
	w.decided = true
	if code == http.StatusNotFound {
		w.caught = true
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *notFoundCatcher) WriteHeaderNow() {
	if !w.decided {
		w.WriteHeader(w.ResponseWriter.Status())
	}
	if !w.caught {
		w.ResponseWriter.WriteHeaderNow()
	}
}

func (w *notFoundCatcher) Write(b []byte) (int, error) {
	if !w.decided {
		w.WriteHeader(w.ResponseWriter.Status())
	}
	if w.caught {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

func (w *notFoundCatcher) WriteString(s string) (int, error) {
	if !w.decided {
		w.WriteHeader(w.ResponseWriter.Status())
	}
	if w.caught {
		return len(s), nil
	}
	return w.ResponseWriter.WriteString(s)
}

func (w *notFoundCatcher) Status() int {
	if w.caught {
		return http.StatusNotFound
	}
	return w.ResponseWriter.Status()
}

func (w *notFoundCatcher) Written() bool {
	return w.caught || w.ResponseWriter.Written()
}

// localThenRemote answers a read on a virtual repository from its hosted
// members (local) and, if they have nothing (404), from its remote member.
// It reports false when the repository has no remote member, leaving the
// caller to answer from the hosted members alone.
func localThenRemote(c *gin.Context, repo *models.Repository, local func(), remote func(m *models.Repository)) bool {
	m := remoteMember(c.Request.Context(), repo)
	if m == nil {
		return false
	}
	orig := c.Writer
	w := &notFoundCatcher{ResponseWriter: orig}
	c.Writer = w
	local()
	c.Writer = orig
	if !w.caught {
		return true
	}
	// Forget the hosted members' 404 and let the remote member answer
	for k := range orig.Header() {
		orig.Header().Del(k)
	}
	orig.WriteHeader(http.StatusOK) // reset the pending status; the remote handler sets its own
	remote(m)
	return true
}
