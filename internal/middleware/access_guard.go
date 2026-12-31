package middleware

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

// AccessGuard is the role check for every /api/v1 route. It is deny by default:
// a route that is not listed below needs a tenant administrator to change
// anything, so a new route is safe until someone decides who may use it.
//
// It also re-reads the caller's account on every request (cached for a few
// seconds) instead of trusting the token alone. A user who is deactivated or
// loses the admin role loses that access within accessCacheTTL, not when their
// token expires, and "is_admin" in the request context is the live value that
// handlers and later guards see.
//
// Access levels, from least to most:
//
//	levelRead        any active user; reading, and requests that only query
//	levelSelf        any active user; managing their own API keys and similar
//	levelContribute  developer, artifact_admin, security_admin, admin
//	levelRepoAdmin   artifact_admin, admin (create and delete repositories)
//	levelSecurity    security_admin, admin (policies, signing keys, reports)
//	levelAudit       auditor, security_admin, admin (audit trail)
//	levelAdmin       admin (everything not listed)
//
// Platform administrators (is_super_admin) pass every level.
type AccessGuard struct {
	lookup AccountLookup
	// Modules holds the rules modules state for their own routes.
	Modules ModuleRules

	mu    sync.Mutex
	cache map[uuid.UUID]cachedAccount
}

// Account is what AccessGuard knows about the caller.
type Account struct {
	Active     bool
	SuperAdmin bool
	Roles      []string
	// MustChangePassword: the password was issued to the user and still has to
	// be replaced. Until then a signed-in session may do nothing else.
	MustChangePassword bool
}

// PasswordChangeRequired is the "code" of the answer to such a session.
const PasswordChangeRequired = "password_change_required"

// AccountLookup loads a user's account; found is false when the user does not
// exist in the token's tenant.
type AccountLookup func(ctx context.Context, userID, tenantID uuid.UUID) (account Account, found bool, err error)

type cachedAccount struct {
	account Account
	found   bool
	at      time.Time
}

const accessCacheTTL = 10 * time.Second

type accessLevel int

const (
	levelRead accessLevel = iota
	levelSelf
	levelContribute
	levelRepoAdmin
	levelSecurity
	levelAudit
	levelAdmin
)

// Context keys set by AccessGuard.
const (
	ContextRoles       = "user_roles"
	ContextAccessLevel = "access_level"
)

// NewAccessGuard builds the guard with a database lookup.
func NewAccessGuard(db *sql.DB) *AccessGuard {
	return NewAccessGuardWithLookup(dbAccountLookup(db))
}

// NewAccessGuardWithLookup builds the guard with a custom lookup (tests).
func NewAccessGuardWithLookup(lookup AccountLookup) *AccessGuard {
	return &AccessGuard{lookup: lookup, cache: map[uuid.UUID]cachedAccount{}}
}

// DBAccountLookup reads accounts from the database (shared with the native
// registries, which authenticate outside the /api/v1 middleware).
func DBAccountLookup(db *sql.DB) AccountLookup { return dbAccountLookup(db) }

// MayWrite reports whether the account's role allows pushing or changing content.
func (a Account) MayWrite() bool { return a.Active && grantedLevel(a) >= levelContribute }

// IsAdmin reports whether the account is a tenant or platform administrator.
func (a Account) IsAdmin() bool { return a.Active && grantedLevel(a) == levelAdmin }

func dbAccountLookup(db *sql.DB) AccountLookup {
	return func(ctx context.Context, userID, tenantID uuid.UUID) (Account, bool, error) {
		var a Account
		var roles pq.StringArray
		err := db.QueryRowContext(ctx, `
			SELECT COALESCE(u.is_active, false), COALESCE(u.is_super_admin, false),
			       COALESCE(array_agg(DISTINCT r.name) FILTER (WHERE r.name IS NOT NULL), '{}'),
			       COALESCE(u.force_password_change, false) AND u.password_hash IS NOT NULL
			FROM users u
			LEFT JOIN user_roles ur ON ur.user_id = u.user_id
			     AND (ur.expires_at IS NULL OR ur.expires_at > NOW())
			LEFT JOIN roles r ON r.role_id = ur.role_id
			WHERE u.user_id = $1 AND u.tenant_id = $2
			GROUP BY u.user_id, u.is_active, u.is_super_admin, u.force_password_change, u.password_hash`, userID, tenantID).Scan(&a.Active, &a.SuperAdmin, &roles, &a.MustChangePassword)
		if err == sql.ErrNoRows {
			return Account{}, false, nil
		}
		if err != nil {
			return Account{}, false, err
		}
		a.Roles = []string(roles)
		return a, true, nil
	}
}

// Handler must run after authentication (it needs user_id and tenant_id).
func (g *AccessGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		userID, okU := c.Get("user_id")
		tenantID, okT := c.Get("tenant_id")
		uid, isU := userID.(uuid.UUID)
		tid, isT := tenantID.(uuid.UUID)
		if !okU || !okT || !isU || !isT {
			deny(c, http.StatusUnauthorized, "Authentication required")
			return
		}

		account, found, err := g.account(c.Request.Context(), uid, tid)
		if err != nil {
			slog.ErrorContext(c.Request.Context(), "account lookup failed", "component", "access", "user_id", uid, "error", err)
			deny(c, http.StatusServiceUnavailable, "Unable to verify access, try again")
			return
		}
		if !found || !account.Active {
			deny(c, http.StatusUnauthorized, "Account is disabled or no longer exists")
			return
		}

		if account.MustChangePassword && !IsMachine(c) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "Change the password you were given before you continue",
				"code":  PasswordChangeRequired,
			})
			return
		}

		granted := grantedLevel(account)
		admin := account.SuperAdmin || hasRole(account.Roles, "admin", "super_admin")
		c.Set("is_admin", admin)
		c.Set("is_super_admin", account.SuperAdmin && mayAdminister(c))
		c.Set(ContextRoles, account.Roles)
		c.Set(ContextAccessLevel, granted)

		required, stated := g.Modules.level(c.Request.Method, c.FullPath())
		if !stated {
			required = requiredLevel(c.Request.Method, c.FullPath())
		}
		if !allows(account, required) {
			slog.WarnContext(c.Request.Context(), "access denied by role", "component", "access",
				"method", c.Request.Method, "route", c.FullPath(), "user_id", uid, "roles", account.Roles)
			deny(c, http.StatusForbidden, "Your role does not allow this action")
			return
		}
		if v, ok := c.Get(ContextAPIKeyCeiling); ok {
			if ceiling, _ := v.(string); !ceilingAllows(ceiling, required) {
				slog.WarnContext(c.Request.Context(), "access denied by API key scopes", "component", "access",
					"method", c.Request.Method, "route", c.FullPath(), "user_id", uid, "ceiling", ceiling)
				deny(c, http.StatusForbidden, "This API key's scopes do not allow this action")
				return
			}
		}
		c.Next()
	}
}

// MayContribute reports whether the request's caller may change content: by
// role, and by the scopes of the API key when one is used.
func MayContribute(c *gin.Context) bool {
	if !CallerMayWrite(c) {
		return false
	}
	if v, ok := c.Get(ContextAPIKeyCeiling); ok {
		ceiling, _ := v.(string)
		return ceilingAllows(ceiling, levelContribute)
	}
	return true
}

func (g *AccessGuard) account(ctx context.Context, userID, tenantID uuid.UUID) (Account, bool, error) {
	g.mu.Lock()
	cached, ok := g.cache[userID]
	g.mu.Unlock()
	if ok && time.Since(cached.at) < accessCacheTTL {
		return cached.account, cached.found, nil
	}
	account, found, err := g.lookup(ctx, userID, tenantID)
	if err != nil {
		return Account{}, false, err
	}
	g.mu.Lock()
	if account.MustChangePassword { // over as soon as the password is changed
		delete(g.cache, userID)
		g.mu.Unlock()
		return account, found, nil
	}
	if len(g.cache) > 10000 {
		g.cache = map[uuid.UUID]cachedAccount{}
	}
	g.cache[userID] = cachedAccount{account: account, found: found, at: time.Now()}
	g.mu.Unlock()
	return account, found, nil
}

func hasRole(roles []string, names ...string) bool {
	for _, r := range roles {
		for _, n := range names {
			if strings.EqualFold(r, n) {
				return true
			}
		}
	}
	return false
}

// allows reports whether the account meets the required level. Levels after
// levelContribute are not a ladder: an auditor may read the audit trail but
// not upload, a security admin may manage policies but not repositories.
func allows(a Account, required accessLevel) bool {
	if a.SuperAdmin || hasRole(a.Roles, "admin", "super_admin") {
		return true
	}
	switch required {
	case levelRead, levelSelf:
		return true
	case levelContribute:
		return hasRole(a.Roles, "developer", "artifact_admin", "security_admin")
	case levelRepoAdmin:
		return hasRole(a.Roles, "artifact_admin")
	case levelSecurity:
		return hasRole(a.Roles, "security_admin")
	case levelAudit:
		return hasRole(a.Roles, "auditor", "security_admin")
	default:
		return false
	}
}

// grantedLevel is the broadest kind of change the caller may make, used to cap
// the scopes of API keys they create.
func grantedLevel(a Account) accessLevel {
	switch {
	case a.SuperAdmin || hasRole(a.Roles, "admin", "super_admin"):
		return levelAdmin
	case hasRole(a.Roles, "developer", "artifact_admin", "security_admin"):
		return levelContribute
	default:
		return levelRead
	}
}

// Capabilities says what an account's roles let it do, by the rules
// AccessGuard enforces. The web UI shows only the screens and actions a user
// can use; the API still checks every request.
type Capabilities struct {
	Contribute         bool `json:"contribute"`          // upload, scan, report builds
	ManageRepositories bool `json:"manage_repositories"` // create and delete repositories, lifecycles
	ManageSecurity     bool `json:"manage_security"`     // policies, legal holds, erasure, CRA reports
	ViewAudit          bool `json:"view_audit"`          // audit trail and compliance records
	TenantAdmin        bool `json:"tenant_admin"`        // users, roles, settings: everything else
	PlatformAdmin      bool `json:"platform_admin"`      // the whole installation
}

// Capabilities returns what the account may do; nothing when it is inactive.
func (a Account) Capabilities() Capabilities {
	if !a.Active {
		return Capabilities{}
	}
	return Capabilities{
		Contribute:         allows(a, levelContribute),
		ManageRepositories: allows(a, levelRepoAdmin),
		ManageSecurity:     allows(a, levelSecurity),
		ViewAudit:          allows(a, levelAudit),
		TenantAdmin:        allows(a, levelAdmin),
		PlatformAdmin:      a.SuperAdmin,
	}
}

// CallerMayWrite reports whether the caller may push or change content (used
// to cap API key scopes).
func CallerMayWrite(c *gin.Context) bool {
	v, _ := c.Get(ContextAccessLevel)
	l, ok := v.(accessLevel)
	return ok && l >= levelContribute
}

// CallerManagesReleases reports whether the caller is an administrator or an
// artifact admin, who may define lifecycles and roll stages back.
func CallerManagesReleases(c *gin.Context) bool {
	if ownerIsAdmin(c) {
		return true
	}
	v, _ := c.Get(ContextRoles)
	roles, _ := v.([]string)
	return hasRole(roles, "artifact_admin")
}

// CallerIsAdmin reports whether the caller acts as a tenant or platform
// administrator: an administrator who signed in, or their API key with an
// administration scope. A key with less, and a CI token, does not.
func CallerIsAdmin(c *gin.Context) bool {
	return ownerIsAdmin(c) && mayAdminister(c)
}

// ownerIsAdmin reports whether AccessGuard found the account, whatever its key
// may do, to be an administrator's.
func ownerIsAdmin(c *gin.Context) bool {
	v, _ := c.Get(ContextAccessLevel)
	l, ok := v.(accessLevel)
	return ok && l == levelAdmin
}

// mayAdminister is false for CI tokens and for API keys without an
// administration scope.
func mayAdminister(c *gin.Context) bool {
	if _, ci := c.Get(ContextCIIdentity); ci {
		return false
	}
	if v, ok := c.Get(ContextAPIKeyCeiling); ok {
		ceiling, _ := v.(string)
		return ceilingAllows(ceiling, levelAdmin)
	}
	return true
}

type accessRule struct {
	methods string // "" = any write method, otherwise e.g. "POST"
	path    string // exact gin route pattern after /api/v1, or a prefix ending in "*"
	level   accessLevel
}

// readRules are GET routes that are not for everyone.
var readRules = []accessRule{
	{path: "/audit/*", level: levelAudit},
	// The compliance overview shows open vulnerabilities and incident deadlines
	{path: "/compliance/overview", level: levelAudit},
	// Legal holds name cases under investigation. Whether one artifact is
	// held is open: it explains why a delete is refused.
	{path: "/compliance/legal-holds/check-artifact/:id", level: levelRead},
	{path: "/compliance/legal-holds*", level: levelAudit},
	// The compliance audit trail and erasure requests name people (data
	// subjects, actors): auditors and security admins only.
	{path: "/compliance/audit-logs*", level: levelAudit},
	{path: "/compliance/erasure-requests*", level: levelAudit},
	{path: "/compliance/erasure-certificates/*", level: levelAudit},
	{path: "/compliance/retention/runs*", level: levelAudit},
	// Retention records name artifacts of every repository
	{path: "/retention/*", level: levelAudit},
	{path: "/encryption/*", level: levelAdmin},
	{path: "/smtp/*", level: levelAdmin},
	// Notification deliveries and pending invitations list people's addresses
	{path: "/email/*", level: levelAdmin},
	{path: "/users/invites", level: levelAdmin},
	{path: "/users/invites/*", level: levelAdmin},
	{path: "/users/invite-statistics", level: levelAdmin},
	// Storage nodes: server paths and bucket addresses
	{path: "/settings/replication*", level: levelAdmin},
	{path: "/copies*", level: levelAdmin},
	{path: "/alerts", level: levelAdmin},
	// Who has a role lists people's addresses
	{path: "/roles/:id/users", level: levelAdmin},
	// How strict the server's download gate and scan limits are
	{path: "/security-tools/settings", level: levelSecurity},
	{path: "/security-tools/*", level: levelRead},
	// Group membership lists people's addresses; the group list itself is
	// open so repository managers can choose groups to grant access to.
	{path: "/groups/:group_id/members", level: levelAdmin},
	// CI trust policies say which pipelines may sign in, and as whom
	{path: "/ci/*", level: levelAdmin},
}

// writeRules lists the changes that are allowed below tenant admin. Order
// matters: the first match wins.
var writeRules = []accessRule{
	// Requests that only query, and self-service
	{methods: "POST", path: "/artifacts/search", level: levelRead},
	{methods: "POST", path: "/properties/search", level: levelRead},
	{methods: "POST", path: "/license/features/:code/check", level: levelRead},
	{methods: "POST", path: "/keys/validate", level: levelSelf},
	{methods: "POST", path: "/keys", level: levelSelf},
	{methods: "DELETE", path: "/keys/:id", level: levelSelf},
	// Each user's own inbox and settings; the store filters by user
	{path: "/notifications*", level: levelSelf},
	{methods: "POST", path: "/embedded/repositories/:id/ota/check", level: levelRead},
	{methods: "POST", path: "/embedded/artifacts/:id/verify", level: levelRead},

	// Repositories
	{methods: "POST", path: "/repositories/test-connection", level: levelContribute},
	{methods: "POST", path: "/repositories", level: levelRepoAdmin},
	{methods: "DELETE", path: "/repositories/:id", level: levelRepoAdmin},
	// Repository permissions and virtual members: repoaccess.Middleware then
	// requires manage access to the repository (a manage grant, or artifact
	// admin on an unrestricted repository), so contributors can be delegates
	{methods: "PUT", path: "/repositories/:id/permissions", level: levelContribute},
	{methods: "DELETE", path: "/repositories/:id/permissions/:permission_id", level: levelContribute},
	{methods: "PUT", path: "/repositories/:id/members", level: levelContribute},
	// Whether its files are copied to the replication targets
	{methods: "PUT", path: "/repositories/:id/copies", level: levelRepoAdmin},
	// Where its files are kept, and the choice for new repositories
	{methods: "POST", path: "/repositories/:id/zone", level: levelRepoAdmin},
	{methods: "PUT", path: "/storage/default-zone", level: levelAdmin},

	// Scan workflows decide which scanners run. Planning one against an
	// artifact changes nothing.
	{methods: "POST", path: "/workflows/dry-run", level: levelRead},
	{methods: "POST", path: "/workflows/:id/dry-run", level: levelRead},
	{path: "/workflows*", level: levelSecurity},
	// Runs the tool's programs to see that they start; changes nothing
	{methods: "POST", path: "/security-tools/:id/health-check", level: levelSecurity},

	// Security policy and signing keys
	{path: "/embedded/repositories/:id/policy", level: levelSecurity},
	{path: "/compliance/policies*", level: levelSecurity},
	// Legal holds: placed, edited and released (two people) by security admins
	{path: "/compliance/legal-holds*", level: levelSecurity},
	// Erasure requests: made and approved (by two different people), run,
	// rejected and cancelled by security admins.
	{methods: "POST", path: "/compliance/erase-request", level: levelSecurity},
	{path: "/compliance/erasure-requests/*", level: levelSecurity},
	// Previewing a retention rule changes nothing; rules and runs delete
	// artifacts, so they need a security admin.
	{methods: "POST", path: "/compliance/retention/rules/preview", level: levelRead},
	{methods: "POST", path: "/compliance/retention/rules/:id/preview", level: levelRead},
	{path: "/compliance/retention/*", level: levelSecurity},
	// Accepting a vulnerability's risk changes what the download policy lets through
	{path: "/security/waivers*", level: levelSecurity},
	// Products, releases and support periods are part of the CRA technical documentation
	// Lifting the protection of a release lets its artifacts be deleted
	{path: "/products/:id/releases/:releaseId/protection", level: levelAdmin},
	{path: "/products*", level: levelSecurity},

	// Lifecycles say how builds are released: artifact admins define them.
	// Promotion rights within a stage (promoter and approver groups) are
	// checked by the promotion engine; approving needs no upload rights,
	// only membership of the stage's approver group.
	{methods: "POST", path: "/lifecycles", level: levelRepoAdmin},
	{methods: "PUT", path: "/lifecycles/:lifecycle", level: levelRepoAdmin},
	{methods: "DELETE", path: "/lifecycles/:lifecycle", level: levelRepoAdmin},
	// Teams say who approves and promotes which projects.
	{methods: "POST", path: "/teams", level: levelRepoAdmin},
	{methods: "PUT", path: "/teams/:team_id", level: levelRepoAdmin},
	{methods: "DELETE", path: "/teams/:team_id", level: levelRepoAdmin},
	{methods: "PUT", path: "/teams/:team_id/projects", level: levelRepoAdmin},
	{methods: "POST", path: "/lifecycles/:lifecycle/stages/:stage/rollback", level: levelContribute},
	{methods: "POST", path: "/lifecycles/:lifecycle/stages/:stage/publications/retry", level: levelContribute},
	{methods: "POST", path: "/builds/:build_id/promote", level: levelContribute},
	{methods: "POST", path: "/promotions/:promotion_id/approvals", level: levelSelf},
	{methods: "POST", path: "/promotions/:promotion_id/cancel", level: levelContribute},
	{methods: "PUT", path: "/repositories/:id/stage-view", level: levelRepoAdmin},
	{methods: "DELETE", path: "/repositories/:id/stage-view", level: levelRepoAdmin},

	// CI builds: whoever may upload may report the build. The builds store
	// decides who may change a given build (its reporter).
	{methods: "POST", path: "/builds", level: levelContribute},
	{methods: "PATCH", path: "/builds/:build_id", level: levelContribute},
	{methods: "POST", path: "/builds/:build_id/artifacts", level: levelContribute},

	// Content: artifacts, properties, scans, charts
	{methods: "POST", path: "/artifacts/upload", level: levelContribute},
	{methods: "POST", path: "/artifacts", level: levelContribute},
	{methods: "DELETE", path: "/artifacts/:id", level: levelContribute},
	{methods: "POST", path: "/artifacts/:id/scan", level: levelContribute},
	{methods: "POST", path: "/artifacts/:id/properties", level: levelContribute},
	{methods: "POST", path: "/artifacts/:id/attestations", level: levelContribute},
	{methods: "POST", path: "/attestations/:id/verify", level: levelContribute},
	{path: "/properties/*", level: levelContribute},
	{path: "/scanning*", level: levelContribute},
	{path: "/embedded/artifacts/*", level: levelContribute},
	// What devices install is for administrators; reporting the outcome is not
	{methods: "POST", path: "/embedded/ota/releases", level: levelAdmin},
	{methods: "POST", path: "/embedded/ota/releases/:releaseId/rollout", level: levelAdmin},
	{path: "/embedded/ota/*", level: levelContribute},
	{path: "/helm/*", level: levelContribute},
	{methods: "POST", path: "/proxy/cache/items/:id/scan", level: levelContribute},
	{methods: "POST", path: "/cache/items/:id/scan", level: levelContribute},
}

// requiredLevel decides what a request needs. Unlisted writes need an admin.
func requiredLevel(method, fullPath string) accessLevel {
	p := strings.TrimPrefix(fullPath, apiPrefix)
	if fullPath == "" {
		// No matching route: gin answers 404 anyway; do not reveal more.
		return levelRead
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		for _, r := range readRules {
			if matchRulePath(r.path, p) {
				return r.level
			}
		}
		return levelRead
	}
	for _, r := range writeRules {
		if r.methods != "" && !strings.Contains(r.methods, method) {
			continue
		}
		if matchRulePath(r.path, p) {
			return r.level
		}
	}
	return levelAdmin
}

func matchRulePath(rule, p string) bool {
	if strings.HasSuffix(rule, "*") {
		prefix := strings.TrimSuffix(rule, "*")
		return strings.HasPrefix(p, prefix) || p == strings.TrimSuffix(prefix, "/")
	}
	return p == rule
}
