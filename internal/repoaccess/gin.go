package repoaccess

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// Context keys.
const (
	// ContextRoleLevel lets an authenticator that has no role list (the
	// native Helm endpoint) state the caller's role level directly.
	ContextRoleLevel = "repoaccess.role_level"
	contextStore     = "repoaccess.store"
	contextRoles     = "user_roles" // set by middleware.AccessGuard
)

// RoleLevel maps tenant role names to the most they allow in a repository.
func RoleLevel(roles []string) Level {
	best := Read
	for _, r := range roles {
		switch strings.ToLower(r) {
		case "admin", "super_admin", "artifact_admin":
			return Manage
		case "developer", "security_admin":
			best = Write
		}
	}
	return best
}

// CallerFrom reads the authenticated caller from the gin context (set by the
// JWT middleware and AccessGuard, or by a native-protocol authenticator).
func CallerFrom(c *gin.Context) (Caller, bool) {
	uid, ok1 := c.Get("user_id")
	tid, ok2 := c.Get("tenant_id")
	userID, ok3 := uid.(uuid.UUID)
	tenantID, ok4 := tid.(uuid.UUID)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return Caller{}, false
	}
	caller := Caller{UserID: userID, TenantID: tenantID, TenantAdmin: c.GetBool("is_admin") || c.GetBool("is_super_admin")}
	if v, ok := c.Get(ContextRoleLevel); ok {
		if l, ok := v.(Level); ok {
			caller.RoleLevel = l
		}
	} else if v, ok := c.Get(contextRoles); ok {
		if roles, ok := v.([]string); ok {
			caller.RoleLevel = RoleLevel(roles)
		}
	}
	if caller.RoleLevel == None {
		caller.RoleLevel = Read
	}
	if caller.TenantAdmin {
		caller.RoleLevel = Manage
	}
	return caller, true
}

// target is what a route acts on.
type target struct {
	kind  string // "repository", "artifact" or "repository-name"
	value string
}

var artifactSegments = map[string]bool{"artifacts": true, "artifact": true, "check-artifact": true}
var artifactParams = map[string]bool{"id": true, "artifact_id": true, "artifactId": true}

// routeTarget finds the repository or artifact a route addresses from its
// pattern, e.g. /api/v1/repositories/:id/stats or /api/v1/artifacts/:id/sbom.
func routeTarget(c *gin.Context) (target, bool) {
	segs := strings.Split(strings.Trim(c.FullPath(), "/"), "/")
	for i, seg := range segs {
		if !strings.HasPrefix(seg, ":") {
			continue
		}
		param := seg[1:]
		if param == "repo" {
			return target{"repository-name", c.Param(param)}, true
		}
		if i == 0 {
			continue
		}
		prev := segs[i-1]
		switch {
		case prev == "repositories" && param == "id" && (i < 2 || segs[i-2] != "air-gapped"):
			return target{"repository", c.Param(param)}, true
		case artifactSegments[prev] && artifactParams[param]:
			return target{"artifact", c.Param(param)}, true
		}
	}
	return target{}, false
}

// NeededLevel is what a request needs in the repository it addresses.
func NeededLevel(method, fullPath string) Level {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return Read
	}
	p := fullPath
	if i := strings.Index(p, "/repositories/:id"); i >= 0 {
		rest := p[i+len("/repositories/:id"):]
		if rest == "" || strings.HasPrefix(rest, "/permissions") || rest == "/members" || rest == "/policy" || rest == "/stage-view" {
			return Manage
		}
	}
	// Requests that only check something
	if strings.HasSuffix(p, "/verify") || strings.HasSuffix(p, "/ota/check") {
		return Read
	}
	return Write
}

// Source is what the middleware needs from the Store.
type Source interface {
	Check(ctx context.Context, c Caller, repoID uuid.UUID, need Level) (Decision, error)
	HiddenRepositories(ctx context.Context, c Caller) (map[uuid.UUID]bool, error)
	RepositoryOfArtifact(ctx context.Context, tenantID, artifactID uuid.UUID) (uuid.UUID, bool, error)
	RepositoryByName(ctx context.Context, tenantID uuid.UUID, name string) (uuid.UUID, bool, error)
}

// Middleware enforces repository permissions on every /api/v1 route that
// addresses a repository or an artifact. Run it after authentication,
// AccessGuard and the tenant database scope.
func Middleware(s Source) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(contextStore, s)
		t, ok := routeTarget(c)
		if !ok {
			c.Next()
			return
		}
		caller, ok := CallerFrom(c)
		if !ok || caller.TenantAdmin {
			c.Next()
			return
		}
		ctx := c.Request.Context()
		var repoID uuid.UUID
		var found bool
		var err error
		switch t.kind {
		case "repository":
			repoID, err = uuid.Parse(t.value)
			found = err == nil
			err = nil
		case "artifact":
			id, perr := uuid.Parse(t.value)
			if perr == nil {
				repoID, found, err = s.RepositoryOfArtifact(ctx, caller.TenantID, id)
			}
		case "repository-name":
			repoID, found, err = s.RepositoryByName(ctx, caller.TenantID, t.value)
		}
		if err != nil {
			slog.ErrorContext(ctx, "repository permission lookup failed", "component", "repoaccess", "error", err)
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to verify access, try again"})
			return
		}
		if !found {
			// Nothing to protect: the handler answers 404 or 400 itself
			c.Next()
			return
		}
		if !enforce(c, s, caller, repoID, NeededLevel(c.Request.Method, c.FullPath())) {
			return
		}
		c.Next()
	}
}

func enforce(c *gin.Context, s Source, caller Caller, repoID uuid.UUID, need Level) bool {
	d, err := s.Check(c.Request.Context(), caller, repoID, need)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "repository permission check failed", "component", "repoaccess", "error", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to verify access, try again"})
		return false
	}
	switch d {
	case Hidden:
		c.AbortWithStatusJSON(http.StatusNotFound, gin.H{"error": "Not found"})
		return false
	case Forbidden:
		slog.WarnContext(c.Request.Context(), "access denied by repository permissions", "component", "repoaccess",
			"user_id", caller.UserID, "repository_id", repoID, "need", need.String(), "route", c.FullPath())
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "You need " + need.String() + " access to this repository"})
		return false
	}
	return true
}

// Require checks a repository the route does not name in its path (an
// upload's form field, say). It answers the request and returns false when
// the caller may not proceed. Without Middleware in the chain it allows.
func Require(c *gin.Context, repoID uuid.UUID, need Level) bool {
	s := storeFrom(c)
	if s == nil {
		return true
	}
	caller, ok := CallerFrom(c)
	if !ok || caller.TenantAdmin {
		return true
	}
	return enforce(c, s, caller, repoID, need)
}

// HiddenFor returns the repositories the caller may not see, for filtering
// lists (nil: nothing hidden).
func HiddenFor(c *gin.Context) (map[uuid.UUID]bool, error) {
	s := storeFrom(c)
	if s == nil {
		return nil, nil
	}
	caller, ok := CallerFrom(c)
	if !ok || caller.TenantAdmin {
		return nil, nil
	}
	return s.HiddenRepositories(c.Request.Context(), caller)
}

// HiddenIDs is HiddenFor as a list, for queries that leave them out.
func HiddenIDs(c *gin.Context) ([]uuid.UUID, error) {
	hidden, err := HiddenFor(c)
	ids := make([]uuid.UUID, 0, len(hidden))
	for id := range hidden {
		ids = append(ids, id)
	}
	return ids, err
}

// RequireArtifact is Require for the repository an artifact is in, for
// routes that name something about an artifact (a scan, an attestation).
func RequireArtifact(c *gin.Context, artifactID uuid.UUID, need Level) bool {
	s := storeFrom(c)
	if s == nil {
		return true
	}
	caller, ok := CallerFrom(c)
	if !ok || caller.TenantAdmin {
		return true
	}
	repoID, found, err := s.RepositoryOfArtifact(c.Request.Context(), caller.TenantID, artifactID)
	if err != nil {
		slog.ErrorContext(c.Request.Context(), "repository permission lookup failed", "component", "repoaccess", "error", err)
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "Unable to verify access, try again"})
		return false
	}
	return !found || enforce(c, s, caller, repoID, need)
}

// AllowsArtifact reports whether the caller has the access to the artifact's
// repository, without answering the request: for responses that show more to
// those who have it. Without Middleware in the chain it allows.
func AllowsArtifact(c *gin.Context, artifactID uuid.UUID, need Level) (bool, error) {
	s := storeFrom(c)
	if s == nil {
		return true, nil
	}
	caller, ok := CallerFrom(c)
	if !ok {
		return false, nil
	}
	if caller.TenantAdmin {
		return true, nil
	}
	repoID, found, err := s.RepositoryOfArtifact(c.Request.Context(), caller.TenantID, artifactID)
	if err != nil || !found {
		return false, err
	}
	d, err := s.Check(c.Request.Context(), caller, repoID, need)
	return err == nil && d == Allow, err
}

// Enforced reports whether Middleware runs for this request.
func Enforced(c *gin.Context) bool { return storeFrom(c) != nil }

func storeFrom(c *gin.Context) Source {
	if v, ok := c.Get(contextStore); ok {
		if s, ok := v.(Source); ok {
			return s
		}
	}
	return nil
}
