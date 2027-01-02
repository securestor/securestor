// Package extension is how a feature plugs into the server without the server
// knowing it. A Module states everything the server needs in one place: its
// routes, who may call each of them and which paid feature they belong to.
//
// Modules are compiled in, not loaded: cmd/api lists them. The paid ones are in
// ee/, which this package and the rest of the core never import.
package extension

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	"github.com/securestor/securestor/internal/auditchain"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/embedded"
	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/notify"
	"github.com/securestor/securestor/internal/posture"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/zones"
	"github.com/securestor/securestor/internal/zones/report"
)

// Access says who may call a route. The zero value is not valid: every route
// has to state it, or the server does not start.
type Access int

const (
	accessUndeclared   Access = iota
	AccessRead                // any active user
	AccessContribute          // developers and up: upload and change content
	AccessRepositories        // artifact admins: create and delete repositories
	AccessSecurity            // security admins: policies, holds, reports
	AccessAudit               // auditors and security admins: the audit trail
	AccessAdmin               // tenant administrators
)

// Route is one API operation under /api/v1.
type Route struct {
	Method  string
	Path    string // gin pattern after /api/v1, for example "/things/:id"
	Access  Access
	Handler gin.HandlerFunc
	// WithoutPlan keeps a route of a paid feature usable without the plan. Only
	// for looking at things, and removing what was set up while the plan was active.
	WithoutPlan bool
}

// Protocol is an API that a standard defines, for clients that do not sign in
// with a session: SCIM, the pages of a sign-in protocol, or public security advisories and the link to unsubscribe. The server's sign-in, access and plan checks
// do not cover it: the module does all three itself.
type Protocol struct {
	Prefix string // the whole path, for example "/scim/v2"
	// Mount registers the routes below Prefix. It must run afterSignIn (the
	// rate limit) once it has set "user_id" for the caller.
	Mount func(r gin.IRouter, afterSignIn ...gin.HandlerFunc)
}

// SignInProtocol adds a sign-in protocol to the single sign-on settings.
type SignInProtocol struct {
	ProviderType string // models.SSOProviderConfig.ProviderType, for example "saml"
	auth.SSOProtocol
}

// SignIn is the core's part of a single sign-on login, for a protocol whose
// identity provider posts its answer to the module.
type SignIn interface {
	// SSOProvider returns a provider's settings.
	SSOProvider(ctx context.Context, providerID uuid.UUID) (*models.SSOProviderConfig, error)
	// ProtocolAllowed answers 403 and returns false without the plan.
	ProtocolAllowed(c *gin.Context, providerType string) bool
	// CompleteLogin checks that the login was started in this browser, has the
	// protocol verify the answer and signs the user in. It writes the response.
	CompleteLogin(c *gin.Context, providerID uuid.UUID, state, answer, method string)
	// EndLogin removes the login's cookie. Call it whatever the outcome, before
	// the response is written.
	EndLogin(c *gin.Context)
}

// Module is one feature.
type Module struct {
	Name string
	// Feature is the paid feature (license.Feature…) all routes belong to.
	// Empty: the module is free.
	Feature string
	Routes  []Route
	// Protocols is empty for most modules.
	Protocols []Protocol
	// SignIn is nil unless the module adds a sign-in protocol.
	SignIn *SignInProtocol
	// PurgeTenant removes what the module keeps of a tenant that is being
	// deleted for good: files, and rows that do not go with the tenant's row.
	// It may run again after a failure. Nil: the module keeps nothing.
	PurgeTenant func(ctx context.Context, tenantID uuid.UUID) error
	// ReportDeadlines feeds the Compliance Dashboard's control for reports to the
	// authorities. Without a module that has it, the control does not apply.
	ReportDeadlines func(ctx context.Context, tenantID uuid.UUID) (posture.ReportDeadlines, error)
	// PromotionGate adds checks to the gate of every lifecycle stage. The core calls it
	// without looking at the plan: a protection must not vanish when a plan ends.
	PromotionGate promotion.Gate
	// Run is work in the background. The server starts it once, on every replica,
	// and ends ctx when it stops: the module makes sure that two replicas do not do
	// the same thing. Nil for most modules.
	Run func(ctx context.Context)
	// AdvisoryMetadata returns the https addresses of the CSAF provider metadata that
	// security.txt names: of one tenant, or of all of them if tenantSlug is empty. Only
	// tenants that chose to publish their security advisories. Nil for most modules.
	AdvisoryMetadata func(ctx context.Context, tenantSlug string) []string
}

// Factory builds a module from what the core offers. An error stops the
// server: a feature that is configured wrongly must not be off silently.
type Factory func(Core) (Module, error)

// Core is what the server offers to modules. Keep it small: add something only
// when a module needs it.
type Core struct {
	DB *sql.DB
	// StoragePath is the server's data folder.
	StoragePath string
	Artifacts   Artifacts
	// Content reads and writes artifact files, encrypted like every upload.
	Content *artifactdata.Store
	// Secrets encrypts small secrets, such as a private key, for a tenant.
	Secrets Secrets
	// ScanImported starts the usual security scan of an artifact that did not
	// arrive through an upload.
	ScanImported func(tenantID uuid.UUID, artifact *models.Artifact)

	// Posture computes the Compliance Dashboard.
	Posture *posture.Service
	// AuditSigner signs what must be provably from this server, with the key of
	// the audit log's checkpoints.
	AuditSigner *auditchain.Signer
	// SBOM returns an artifact's software bill of materials.
	SBOM func(ctx context.Context, tenantID, artifactID uuid.UUID) (*embedded.SBOMSummary, []byte, error)
	// PolicyCheck returns the policy decision about an artifact and, as JSON,
	// the reasons for it.
	PolicyCheck func(ctx context.Context, tenantID, artifactID uuid.UUID) (decision string, document []byte, err error)

	// What modules need for checks and records of their own:

	// Licensed returns nil if the plan includes a paid feature, else why not.
	Licensed func(feature string) error
	// TenantStatus is a tenant's lifecycle status, for example "suspended".
	TenantStatus func(ctx context.Context, tenantID uuid.UUID) (string, error)
	// CallerIsAdmin reports whether an /api/v1 caller administers the tenant.
	CallerIsAdmin func(*gin.Context) bool
	// MayLeave returns nil if files of repositories may leave their storage
	// zones, and otherwise an error whose text is for the person who asked
	// (*zones.Refused). Ask before each export of files.
	MayLeave func(ctx context.Context, l zones.Leaving) error
	// WhereFiles says where the files of a tenant are, or those of one
	// repository. With list it names each file. A *zones.Refused is for the
	// person who asked.
	WhereFiles func(ctx context.Context, tenantID uuid.UUID, repositoryID *uuid.UUID, list bool) (*report.Report, error)
	// Audit writes to the tenant's audit log.
	Audit func(ctx context.Context, e AuditEvent)
	// Remind tells one user (event.UserID) about a duty with a deadline, in the
	// app and by email, whatever their notification settings say. email may be
	// empty. It returns an error if the user was told neither way.
	Remind func(ctx context.Context, event notify.Event, email, text string) error
	// Mail sends messages to a tenant's own customers.
	Mail TenantMail
	// RevokeSessions ends a user's sessions.
	RevokeSessions func(ctx context.Context, userID uuid.UUID) error
	// SignIn completes single sign-on logins.
	SignIn SignIn
}

// Secrets encrypts small secrets at rest with the keys of a tenant.
type Secrets interface {
	Seal(ctx context.Context, tenantID uuid.UUID, plain []byte) ([]byte, error)
	Open(ctx context.Context, tenantID uuid.UUID, stored []byte) ([]byte, error)
}

// TenantMail sends through the mail server that a tenant set up for itself, never
// through the installation's. *service.EmailService implements it.
type TenantMail interface {
	// TenantSender returns the address it sends from; empty without such a server.
	TenantSender(ctx context.Context, tenantID uuid.UUID) (string, error)
	SendAsTenant(ctx context.Context, tenantID uuid.UUID, m service.TenantMessage) error
}

// AuditEvent is one change, or an attempt if Error is set.
type AuditEvent struct {
	TenantID                 uuid.UUID
	EventType, Action        string // for example "scim", "scim.user.create"
	ResourceType, ResourceID string
	Details                  map[string]any
	// Who did it; empty for a change by the system.
	UserID, IPAddress, UserAgent string
	Error                        string
}

// Artifacts is the artifact catalogue.
type Artifacts interface {
	GetByID(id uuid.UUID) (*models.Artifact, error)
	CreateWithTenant(tenantID uuid.UUID, artifact *models.Artifact) error
}

// Area is the part of the API that belongs to a paid feature.
type Area struct {
	Feature string
	Prefix  string // after /api/v1; the whole path for a Protocol
	// Protocol marks the area of a module's Protocol.
	Protocol bool
	// Exact: only GET on this gin pattern is paid; the paths around it are free.
	Exact bool
	// Changes: reading below Prefix is free and belongs to the core; only
	// changes are paid.
	Changes bool
}

func (a Area) covers(method, path string) bool {
	if a.Changes && method == http.MethodGet {
		return false
	}
	return path == a.Prefix || !a.Exact && strings.HasPrefix(path, a.Prefix+"/")
}

// Endpoint is a method and gin pattern after /api/v1.
type Endpoint struct{ Method, Path string }

// Endpoints are the routes that answer for the area, unless it is a Protocol's,
// in a build without its module.
func (a Area) Endpoints() []Endpoint {
	if a.Exact {
		return []Endpoint{{http.MethodGet, a.Prefix}}
	}
	var out []Endpoint
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if a.Changes && method == http.MethodGet {
			continue
		}
		// Prefix itself needs its own answer, or gin redirects it
		out = append(out, Endpoint{method, a.Prefix}, Endpoint{method, a.Prefix + NotInBuild})
	}
	return out
}

// PaidAreas lists the API of every paid feature that is a module. The core
// keeps it so that a build without the module still answers "not in your plan"
// there instead of "not found".
func PaidAreas() []Area {
	return []Area{
		{Feature: license.FeatureAirGapped, Prefix: "/enterprise/air-gapped"},
		{Feature: license.FeatureComplianceReports, Prefix: "/cra"},
		{Feature: license.FeatureComplianceReports, Prefix: "/compliance/export"},
		{Feature: license.FeatureComplianceReports, Prefix: "/storage/report"},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/advisories"},
		{Feature: license.FeatureComplianceReports, Prefix: "/advisories/publication"},
		{Feature: license.FeatureComplianceReports, Prefix: "/csaf", Protocol: true},
		{Feature: license.FeatureComplianceReports, Prefix: "/api/notices", Protocol: true},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/contacts"},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/releases/:releaseId/technical-file", Exact: true},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/releases/:releaseId/technical-files"},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/documents"},
		{Feature: license.FeatureComplianceReports, Prefix: "/products/:id/risk-assessment"},
		{Feature: license.FeaturePolicyGates, Prefix: "/compliance/policies", Changes: true},
		{Feature: license.FeaturePolicyGates, Prefix: "/compliance/policies/:id/versions", Exact: true},
		{Feature: license.FeaturePolicyGates, Prefix: "/compliance/policies/:id/versions/:version", Exact: true},
		{Feature: license.FeaturePolicyGates, Prefix: "/compliance/policy-templates", Exact: true},
		{Feature: license.FeatureSAMLSSO, Prefix: "/api/v1/auth/sso/saml", Protocol: true},
		{Feature: license.FeatureSCIM, Prefix: "/admin/scim"},
		{Feature: license.FeatureSCIM, Prefix: "/scim/v2", Protocol: true},
	}
}

// NotInBuild ends the path of the route that answers for a paid area no module
// serves in this build; see Area.Endpoints.
const NotInBuild = "/*not_in_this_build"

// Missing returns the paid areas no module serves in this build.
func Missing(modules []Module) []Area {
	return slices.DeleteFunc(PaidAreas(), func(a Area) bool {
		return slices.ContainsFunc(modules, func(m Module) bool { return m.Feature == a.Feature })
	})
}

// Build makes the modules and checks them together.
func Build(core Core, factories []Factory) ([]Module, error) {
	modules := make([]Module, 0, len(factories))
	for _, factory := range factories {
		m, err := factory(core)
		if err != nil {
			return nil, fmt.Errorf("module %q: %w", m.Name, err)
		}
		modules = append(modules, m)
	}
	return modules, Validate(modules)
}

// Validate reports every mistake that would leave a route unprotected or a
// paid feature free.
func Validate(modules []Module) error {
	var problems []error
	bad := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	names, routes, signIns := map[string]bool{}, map[string]string{}, map[string]string{}
	methods := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}

	for _, m := range modules {
		if m.Name == "" || names[m.Name] {
			bad("module %q needs a name of its own", m.Name)
		}
		names[m.Name] = true
		if len(m.Routes) == 0 && len(m.Protocols) == 0 {
			bad("module %s has no routes", m.Name)
		}
		if m.Feature != "" {
			if _, paid := license.MinimumTier(m.Feature); !paid {
				bad("module %s: %q is not a paid feature", m.Name, m.Feature)
			}
		}
		for _, r := range m.Routes {
			id := r.Method + " " + r.Path
			if other, taken := routes[id]; taken {
				bad("%s belongs to both %s and %s", id, other, m.Name)
			}
			routes[id] = m.Name
			if !slices.Contains(methods, r.Method) || !strings.HasPrefix(r.Path, "/") {
				bad("module %s: %q is not a valid route", m.Name, id)
			}
			if r.Access <= accessUndeclared || r.Access > AccessAdmin {
				bad("module %s: %s does not say who may use it", m.Name, id)
			}
			if r.Handler == nil {
				bad("module %s: %s has no handler", m.Name, id)
			}
			// Paid routes stay inside their area, and nothing else enters it
			for _, a := range PaidAreas() {
				if !a.Protocol && a.covers(r.Method, r.Path) && a.Feature != m.Feature {
					bad("module %s: %s is in the area of the paid feature %s", m.Name, id, a.Feature)
				}
			}
			if m.Feature != "" && !slices.ContainsFunc(PaidAreas(), func(a Area) bool {
				return !a.Protocol && a.Feature == m.Feature && a.covers(r.Method, r.Path)
			}) {
				bad("module %s: %s is outside the paid area of %s (extension.PaidAreas)", m.Name, id, m.Feature)
			}
		}
		if s := m.SignIn; s != nil {
			if s.ProviderType == "" || s.SSOProtocol == nil {
				bad("module %s: its sign-in protocol is incomplete", m.Name)
			}
			if other, taken := signIns[s.ProviderType]; taken {
				bad("sign-in with %s belongs to both %s and %s", s.ProviderType, other, m.Name)
			}
			signIns[s.ProviderType] = m.Name
		}
		for _, p := range m.Protocols {
			if other, taken := routes[p.Prefix]; taken {
				bad("%s belongs to both %s and %s", p.Prefix, other, m.Name)
			}
			routes[p.Prefix] = m.Name
			if p.Mount == nil {
				bad("module %s: %s has no handlers", m.Name, p.Prefix)
			}
			if !slices.Contains(PaidAreas(), Area{Feature: m.Feature, Prefix: p.Prefix, Protocol: true}) {
				bad("module %s: %s is not a protocol of its paid feature (extension.PaidAreas)", m.Name, p.Prefix)
			}
		}
	}
	return errors.Join(problems...)
}
