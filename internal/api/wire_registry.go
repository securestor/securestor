package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/artifactdata"
	authctx "github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/mfa"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/registry"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/tenantpolicy"
	"golang.org/x/crypto/hkdf"
)

// registryDownloadKey derives the key for download addresses, so that it is no use for sessions.
func registryDownloadKey(secret string) []byte {
	key := make([]byte, 32)
	if secret == "" {
		_, _ = rand.Read(key) // development only: valid until the restart
		return key
	}
	_, _ = io.ReadFull(hkdf.New(sha256.New, []byte(secret), nil, []byte("securestor/registry/download-address/v1")), key)
	return key
}

// newRegistryService builds the native package-manager endpoints: Docker
// Registry v2, npm and PyPI. Every credential is checked against the live
// account, pushes are audited, gated by the license and encrypted like
// hosted uploads, and pulls pass the download gate. Pushes are scanned
// through the upload handler.
func newRegistryService(cfg *config.Config, db *sql.DB, p *platformStage, sc *scanningStage, id *identityStage, g *governanceStage, uploadDownloadHandler *handlers.UploadDownloadHandler, remoteProxyHandler *handlers.RemoteProxyHandler) *registry.Service {
	repositoryService := p.repositoryService
	artifactService := p.artifactService
	blobStorage := p.blobStorage
	encryptionService := p.encryptionService
	tmkService := p.tmkService
	embeddedService := sc.embeddedService
	passwordService := id.passwordService
	userManagementService := id.userManagementService
	apiKeyService := id.apiKeyService
	jwtAuth := id.jwtAuth
	auditLogService := id.auditLogService
	licenseManager := id.licenseManager
	lockoutService := id.lockoutService
	mfaService := id.mfaService
	downloadGate := g.downloadGate

	// Native package-manager endpoints: Docker Registry v2 (/v2/), npm (/npm/<repo>/), PyPI (/pypi/<repo>/)
	// Every registry credential (session token, API key, password) is checked
	// against the live account: disabled users are refused and read-only roles
	// cannot push, whatever the credential says.
	lookupAccount := middleware.DBAccountLookup(db)
	withRole := func(ctx context.Context, p *registry.Principal, err error) (*registry.Principal, error) {
		if err != nil {
			return nil, err
		}
		account, found, lerr := lookupAccount(ctx, p.UserID, p.TenantID)
		if lerr != nil {
			return nil, lerr
		}
		if !found || !account.Active {
			return nil, errors.New("account is disabled")
		}
		if account.MustChangePassword && !p.APIKey {
			return nil, errors.New("change the password you were given first: sign in to the web console")
		}
		p.RoleMayWrite = account.MayWrite()
		p.IsAdmin = account.IsAdmin()
		p.SuperAdmin = account.SuperAdmin
		return p, nil
	}
	uploads := &artifactdata.Store{Blobs: blobStorage, Encryption: encryptionService, KMSKeyID: cfg.AWSKMSKeyID}
	backend := &registry.SQLBackend{DB: db, Repositories: repositoryService, Artifacts: artifactService, Blobs: blobStorage}
	registryService := &registry.Service{
		StageViews:   stageViewSource{g.promotionEngine.Store},
		TenantStatus: id.tenantManagementService.GetTenantStatus,
		SigningKeys:  registry.SQLSigningKeys{DB: db},
		DownloadKey:  registryDownloadKey(cfg.JWTSecret),
		RPMEntries:   registry.SQLRPMIndexEntries{DB: db},
		Backend:      backend,
		Lock:         backend.Lock,
		Audit: func(ctx context.Context, ev registry.AuditEvent) {
			uid := ev.UserID.String()
			entry := &service.AuditLogEntry{
				TenantID: ev.TenantID.String(), EventType: ev.Action, ResourceType: "artifact",
				ResourceID: ev.ArtifactID.String(), UserID: &uid, Action: ev.Action,
				IPAddress: ev.ClientIP, UserAgent: ev.UserAgent, Success: ev.Success, ErrorMessage: ev.Reason,
				Metadata: map[string]interface{}{
					"format": ev.Format, "repository": ev.Repository, "name": ev.Name, "version": ev.Version,
					"digest": ev.Digest, "username": ev.Username, "api_key": ev.APIKey,
				},
			}
			if err := auditLogService.LogEvent(ctx, entry); err != nil {
				slog.ErrorContext(ctx, "registry audit event not recorded", "action", ev.Action, "repository", ev.Repository, "error", err)
			}
		},
		Auth: registry.CredentialChecks{
			Token: func(token string) (*registry.Principal, error) {
				claims, err := jwtAuth.ValidateToken(token)
				if err != nil {
					return nil, err
				}
				userID, err1 := uuid.Parse(claims.UserID)
				tenantID, err2 := uuid.Parse(claims.TenantID)
				if err1 != nil || err2 != nil {
					return nil, errors.New("invalid token subject")
				}
				return withRole(context.Background(), &registry.Principal{UserID: userID, TenantID: tenantID, Username: claims.Username}, nil)
			},
			APIKey: func(ctx context.Context, key string) (*registry.Principal, error) {
				k, err := apiKeyService.ValidateAPIKey(ctx, key)
				if err != nil {
					return nil, err
				}
				go recordAPIKeyUse(ctx, apiKeyService, k.KeyID)
				return withRole(ctx, &registry.Principal{UserID: k.UserID, TenantID: k.TenantID, Username: k.Username, Scopes: k.Scopes, APIKey: true}, nil)
			},
			// The tenant's allowed networks apply to registry clients too
			Admit: func(r *http.Request, p *registry.Principal) error {
				if p.SuperAdmin {
					return nil
				}
				policy, err := tenantpolicy.For(r.Context(), p.TenantID)
				if err != nil {
					return fmt.Errorf("could not check the tenant's network policy: %w", err)
				}
				if !policy.AllowsIP(authctx.ClientIP(r.Context())) {
					return errors.New("access from this network is not allowed by your organization")
				}
				return nil
			},
			Password: func(ctx context.Context, username, password string) (*registry.Principal, error) {
				// Lockout is keyed by the client IP that ClientRateLimit put in ctx
				if err := lockoutService.CheckLockout(ctx, username); err != nil {
					return nil, err
				}
				user, err := userManagementService.SignIn(ctx, username, func(hash string) bool {
					return passwordService.VerifyPassword(password, hash) == nil
				})
				if err != nil {
					lockoutService.RecordFailedAttempt(ctx, username)
					return nil, errors.New("invalid credentials")
				}
				if !user.IsSuperAdmin {
					if off, err := id.ssoService.PasswordsOff(ctx, user.TenantID); err != nil {
						return nil, err
					} else if off {
						return nil, fmt.Errorf("%w: use an API key", authctx.ErrPasswordsOff)
					}
				}
				// A password alone is one factor: accounts with two-step
				// verification (or required to have it) use API keys here.
				mu := mfa.User{ID: user.ID, TenantID: user.TenantID, IsAdmin: user.IsSuperAdmin || user.IsAdmin()}
				if on, err := mfaService.Enabled(ctx, user.ID, user.TenantID); err != nil || on {
					return nil, errors.New("two-step verification is on for this account: use an API key")
				}
				if required, _ := mfaService.Required(ctx, mu); required {
					return nil, errors.New("two-step verification is required for this account: use an API key")
				}
				lockoutService.RecordSuccess(ctx, username)
				return withRole(ctx, &registry.Principal{UserID: user.ID, TenantID: user.TenantID, Username: user.Username}, nil)
			},
		},
		Gate: downloadgate.Chain(embeddedService.CheckDownload, downloadGate.CheckArtifact, g.workflowEnforcer.CheckDownload),
		Scan: uploadDownloadHandler.TriggerScan,
		OpenUpload: func(ctx context.Context, a *models.Artifact) (registry.Blob, error) {
			return uploads.Open(ctx, a)
		},
		MaxBlobBytes: int64(registryMaxBlobMB()) << 20,
		UploadDir:    filepath.Join(cfg.StoragePath, "registry-uploads"),
	}
	// Remote repositories read through the proxy (cache, integrity checks, download gate)
	if remoteProxyHandler != nil {
		registryService.Remote = remoteProxyHandler
	}
	// Registry content is envelope-encrypted with the tenant's keys, like hosted uploads
	if cfg.EncryptionEnabled && encryptionService != nil {
		registryService.Sealer = &registry.EnvelopeSealer{Encryption: encryptionService, TMK: tmkService, KMSKeyID: cfg.AWSKMSKeyID}
	} else if cfg.EncryptionEnforced {
		registryService.RefuseWrites = "encryption is enforced but not enabled; native registry pushes are disabled"
	}
	// With an object store, chunked Docker uploads are staged there too, so
	// each request of one push may reach any replica.
	if store := blobStorage.ObjectStore(); store != nil {
		registryService.Uploads = registry.ObjectUploads{Store: store, Sealer: registryService.Sealer}
	}
	// In a storage zone they are staged there
	registryService.Uploads = registry.ZoneUploads{Zones: p.zones, Otherwise: registryService.Uploads, Dir: registryService.UploadDir, Sealer: registryService.Sealer}
	// An expired license makes the whole installation read-only, native registries
	// included, and licensed artifact/storage limits apply to pushes too
	registryService.WriteGate = func(ctx context.Context, tenantID uuid.UUID) error {
		return licenseManager.ContentWritesAllowed()
	}
	return registryService
}

// stageViewSource tells the registry which virtual repositories are stage
// views and what they may serve.
type stageViewSource struct{ store *promotion.Store }

func (v stageViewSource) ViewFilter(ctx context.Context, tenantID, repositoryID uuid.UUID) (*registry.StageFilter, error) {
	ids, digests, ok, err := v.store.ViewArtifacts(ctx, tenantID, repositoryID)
	if err != nil || !ok {
		return nil, err
	}
	return &registry.StageFilter{Artifacts: ids, Digests: digests}, nil
}
