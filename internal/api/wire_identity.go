package api

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/securestor/securestor/internal/tenantpolicy"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/bootstrap"
	"github.com/securestor/securestor/internal/ciauth"
	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/license"
	"github.com/securestor/securestor/internal/mfa"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/ratelimit"
	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/tenant"
)

// identity is users, tenants, sign-in (passwords, MFA, SSO, lockout,
// sessions), email, audit logging and licensing.
type identityStage struct {
	// notifier sends account and compliance notices (in-app and email).
	notifier                 *service.Notifier
	passwordService          *service.PasswordService
	userManagementService    *service.UserManagementService
	userManagementHandler    *handlers.UserManagementHandler
	smtpConfigurationHandler *handlers.SMTPConfigurationHandler
	emailOutbox              *service.EmailOutbox
	emailService             *service.EmailService
	emailDeliveryHandler     *handlers.EmailDeliveryHandler
	roleManagementHandler    *handlers.RoleManagementHandler
	apiKeyService            *service.APIKeyManagementService
	apiKeyHandler            *handlers.APIKeyManagementHandler
	tenantManagementService  *service.TenantManagementService
	tenantManagementHandler  *handlers.TenantManagementHandler
	tenantLifecycleHandler   *handlers.TenantLifecycleHandler
	tenantPolicyHandler      *handlers.TenantPolicyHandler
	propertyHandler          *handlers.PropertyHandler
	jwtAuth                  *middleware.JWTAuth
	ginJWTAuth               *middleware.GinJWTAuth
	ciTrustHandler           *handlers.CITrustHandler
	auditLogService          *service.AuditLogService
	userSessionService       *service.UserSessionService
	auditLogHandler          *handlers.AuditLogHandler
	ssoHandler               *handlers.SSOHandler
	ssoService               *auth.SSOService
	licenseManager           *license.Manager
	licenseHandler           *handlers.LicenseHandler
	lockoutService           *auth.LockoutService
	rateStore                ratelimit.Store
	authBasicHandler         *handlers.AuthBasicHandler
	mfaService               *mfa.Service
	passwordReset            *service.PasswordResetService
	tenantResolver           *tenant.TenantResolver
	tenantMiddleware         *tenant.Middleware
	// sharedRedis is the Redis client shared by rate limits, lockout and real-time fan-out (nil without Redis).
	sharedRedis *redis.Client
}

// wireIdentity builds users, tenants, sign-in (passwords, MFA, SSO, lockout and
// rate limits, sessions), email, audit logging and licensing.
func wireIdentity(cfg *config.Config, db *sql.DB, p *platformStage, sc *scanningStage) *identityStage {
	alertNotifier := sc.alertNotifier
	cacheService := sc.cacheService

	// Initialize user management service and handler
	passwordService := service.NewPasswordService()
	emailConfig := service.LoadEmailConfigFromEnv()
	emailService := service.NewEmailService(emailConfig)

	// Enable tenant-specific SMTP support
	// Production requires SMTP_ENCRYPTION_KEY (config.ValidateProduction);
	// development keeps the old built-in key so existing data still decrypts.
	encryptionKey := cfg.SMTPEncryptionKey
	if encryptionKey == "" {
		encryptionKey = "your-32-byte-encryption-key-change-this!"
	}
	emailService.SetDatabase(db, encryptionKey)

	userManagementService := service.NewUserManagementService(db, emailService)
	userManagementHandler := handlers.NewUserManagementHandler(userManagementService, passwordService, emailService)

	// Initialize SMTP configuration handler
	smtpConfigurationHandler := handlers.NewSMTPConfigurationHandler(emailService.GetSMTPService())

	// Notification emails: queued in the database, delivered with retries
	emailOutbox := service.NewEmailOutbox(db, emailService)
	emailDeliveryHandler := handlers.NewEmailDeliveryHandler(emailOutbox, emailService)
	notifier := service.NewNotifier(emailOutbox, userManagementService, emailService.BaseURL())
	notifier.SetInApp(sc.notifications)
	sc.notifications.SetMailer(func(ctx context.Context, tenantID uuid.UUID, to, subject, text, kind string) error {
		return emailOutbox.Enqueue(ctx, service.Message{TenantID: tenantID, To: to, Subject: subject, Text: text, Kind: kind})
	}, emailService.BaseURL())
	userManagementHandler.SetNotifier(notifier)
	userManagementService.OnInviteAccepted = notifier.InviteAccepted
	// Security alerts by email (ALERT_EMAIL_TO), through the platform SMTP server
	alertNotifier.SetEmailSender(func(ctx context.Context, to []string, subject, text string) error {
		var errs []error
		for _, addr := range to {
			if err := emailOutbox.Enqueue(ctx, service.Message{To: addr, Subject: subject, Text: text, Kind: "alert"}); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	})
	if !emailService.Configured() {
		slog.Warn("no smtp server configured (SMTP_HOST); invitations, notices and email alerts are not sent unless a tenant sets up its own", "component", "email")
	}

	// Initialize role management service and handler
	roleManagementService := service.NewRoleManagementService(db)
	roleManagementHandler := handlers.NewRoleManagementHandler(roleManagementService)

	// Initialize API key management service and handler
	apiKeyService := service.NewAPIKeyManagementService(db)
	apiKeyHandler := handlers.NewAPIKeyManagementHandler(apiKeyService)
	apiKeyHandler.SetNotifier(notifier)

	// Initialize tenant management service and handler
	tenantManagementService := service.NewTenantManagementService(db)
	tenantManagementHandler := handlers.NewTenantManagementHandler(tenantManagementService).WithProvisioner(
		func(ctx context.Context, tenantID string, admin bootstrap.TenantAdminSpec) (string, error) {
			return bootstrap.ProvisionTenant(ctx, db, tenantID, admin)
		})
	tenantLifecycleHandler := handlers.NewTenantLifecycleHandler(tenantManagementService)
	// Tenant settings: enforced policies, versioned, cached per replica
	tenantPolicies := tenantpolicy.NewService(db)
	tenantpolicy.SetDefault(tenantPolicies)
	tenantPolicyHandler := handlers.NewTenantPolicyHandler(tenantPolicies)

	auditLogService := service.NewAuditLogService(db)

	// Initialize property management service and handler
	propertyRepo := repository.NewPropertyRepository(db)
	propertyService := newPropertyService(cfg, propertyRepo, p)
	propertyHandler := handlers.NewPropertyHandler(propertyService, auditLogService)

	// Revocable sessions: logout, "sign out everywhere", password changes and
	// deactivation end tokens server-side (see middleware/sessions.go)
	middleware.SetSessions(middleware.NewSessions(db))

	// Initialize JWT auth middleware
	jwtAuth := middleware.NewJWTAuth()
	ginJWTAuth := middleware.NewGinJWTAuth(jwtAuth)
	// API keys work on /api/v1 too, within their scopes (CLI, scripts, CI)
	ginJWTAuth.SetAPIKeyValidator(func(ctx context.Context, key string) (*middleware.APIKeyPrincipal, error) {
		k, err := apiKeyService.ValidateAPIKey(ctx, key)
		if err != nil {
			return nil, err
		}
		go recordAPIKeyUse(ctx, apiKeyService, k.KeyID)
		return &middleware.APIKeyPrincipal{KeyID: k.KeyID, UserID: k.UserID, TenantID: k.TenantID, Username: k.Username, Scopes: k.Scopes}, nil
	})
	// CI systems sign in with their OIDC identity token (trusted publishing)
	ciTrustStore := ciauth.NewStore(db)
	ciTrustHandler := handlers.NewCITrustHandler(ciTrustStore, &ciauth.Exchanger{
		Store: ciTrustStore,
		Keys:  ciauth.DiscoveryKeys(auth.NewOIDCProvider, auth.GuardedContext),
		Mint:  jwtAuth.GenerateCIToken,
	})

	// Initialize audit logging services
	userSessionService := service.NewUserSessionService(db, auditLogService)

	// Initialize audit log handler for API endpoints
	auditLogHandler := handlers.NewAuditLogHandler(auditLogService)

	ssoService, ssoHandler := newSSO(db, userManagementService, jwtAuth)
	slog.Debug("sso handler initialized")

	// Initialize license manager and handler for enterprise licensing
	licenseManager := license.NewManager(db)
	licenseHandler := handlers.NewLicenseHandler(repository.NewLicenseRepository(db), licenseManager)
	ssoHandler.SetFeatureChecker(licenseManager) // SAML is a Team-plan feature
	slog.Debug("license handler initialized")

	// Brute-force protection and request rate limits share Redis across
	// replicas; without Redis (or while it is down) each replica enforces them
	// in memory, so they are never off.
	var sharedRedis *redis.Client
	if cacheService != nil && cacheService.GetRedisClient() != nil {
		sharedRedis = cacheService.GetRedisClient().GetClient()
	}
	lockoutService := auth.NewLockoutService(sharedRedis)
	rateStore := ratelimit.New(sharedRedis)
	slog.Info("lockout and rate limiting initialized", "component", "auth", "shared_store", sharedRedis != nil)

	// Initialize basic auth handler with audit logging
	authBasicHandler := handlers.NewAuthBasicHandler(userManagementService, passwordService, jwtAuth, auditLogService, userSessionService, lockoutService)
	ssoHandler.SetSignInRecorder(authBasicHandler.AuditSignIn)
	authBasicHandler.SetNotifier(notifier)
	authBasicHandler.SetPasswordsOff(ssoService.PasswordsOff)
	authBasicHandler.SetAccountLookup(middleware.DBAccountLookup(db))

	// Two-step verification (TOTP) for password sign-in
	mfaRoot, mfaDerived, err := mfa.RootKey(cfg.MFASecretKey, cfg.JWTSecret)
	if err != nil {
		slog.Error("two-step verification root key unavailable", "component", "mfa", "error", err)
		os.Exit(1)
	}
	if mfaDerived {
		slog.Warn("MFA_SECRET_KEY is not set; two-step verification keys are derived from JWT_SECRET, so rotating JWT_SECRET will require users to set up their authenticator again", "component", "mfa")
	}
	mfaKeys, err := mfa.NewKeys(mfaRoot)
	if err != nil {
		slog.Error("two-step verification keys unavailable", "component", "mfa", "error", err)
		os.Exit(1)
	}
	mfaFloor, _ := mfa.ParsePolicy(cfg.MFAMinimumPolicy)
	mfaService := &mfa.Service{DB: db, Keys: mfaKeys, Issuer: cfg.MFAIssuer, Floor: mfaFloor}
	authBasicHandler.SetMFA(mfaService)
	slog.Info("two-step verification enabled", "component", "mfa", "minimum_policy", mfaFloor)
	passwordReset := service.NewPasswordResetService(db, emailService, userManagementService, notifier)
	passwordReset.SetPasswordsOff(ssoService.PasswordsOff)
	authBasicHandler.SetPasswordReset(passwordReset)

	// Initialize tenant resolver and middleware
	tenantResolver, err := tenant.NewTenantResolver(tenant.TenantResolverConfig{
		DB:                db,
		DefaultTenantSlug: "admin", // Use 'admin' tenant for localhost (default admin user)
		CacheTTL:          5 * time.Minute,
		EnableCache:       true,
	})
	if err != nil {
		slog.Error("tenant resolver creation failed", "component", "tenant", "error", err)
		os.Exit(1)
	}

	tenantMiddleware := tenant.NewMiddleware(tenant.MiddlewareConfig{
		Resolver:      tenantResolver,
		BaseDomain:    "localhost", // Change to production domain in production
		HeaderName:    "X-Tenant-Slug",
		AllowNoTenant: true, // Allow requests without tenant (uses default)
	})
	slog.Debug("tenant middleware initialized")

	return &identityStage{
		notifier:                 notifier,
		sharedRedis:              sharedRedis,
		passwordService:          passwordService,
		userManagementService:    userManagementService,
		userManagementHandler:    userManagementHandler,
		smtpConfigurationHandler: smtpConfigurationHandler,
		emailOutbox:              emailOutbox,
		emailService:             emailService,
		emailDeliveryHandler:     emailDeliveryHandler,
		roleManagementHandler:    roleManagementHandler,
		apiKeyService:            apiKeyService,
		apiKeyHandler:            apiKeyHandler,
		tenantManagementService:  tenantManagementService,
		tenantManagementHandler:  tenantManagementHandler,
		tenantLifecycleHandler:   tenantLifecycleHandler,
		tenantPolicyHandler:      tenantPolicyHandler,
		propertyHandler:          propertyHandler,
		jwtAuth:                  jwtAuth,
		ginJWTAuth:               ginJWTAuth,
		ciTrustHandler:           ciTrustHandler,
		auditLogService:          auditLogService,
		userSessionService:       userSessionService,
		auditLogHandler:          auditLogHandler,
		ssoHandler:               ssoHandler,
		ssoService:               ssoService,
		licenseManager:           licenseManager,
		licenseHandler:           licenseHandler,
		lockoutService:           lockoutService,
		rateStore:                rateStore,
		authBasicHandler:         authBasicHandler,
		mfaService:               mfaService,
		passwordReset:            passwordReset,
		tenantResolver:           tenantResolver,
		tenantMiddleware:         tenantMiddleware,
	}
}

// newSSO builds single sign-on; its sign-ins end in a session of ours.
func newSSO(db *sql.DB, users *service.UserManagementService, jwtAuth *middleware.JWTAuth) (*auth.SSOService, *handlers.SSOHandler) {
	ssoService := auth.NewSSOService(db)
	ssoHandler := handlers.NewSSOHandler(ssoService, repository.NewSSORepository(db))
	ssoHandler.SetTokenIssuer(func(ctx context.Context, userID uuid.UUID) (string, error) {
		user, err := users.GetUserByID(ctx, userID)
		if err != nil {
			return "", err
		}
		if !user.IsActive {
			return "", errors.New("user is deactivated")
		}
		return jwtAuth.GenerateTokenWithin(handlers.SessionLimit(ctx), user.ID, user.TenantID, user.Username, user.Email, user.IsAdmin())
	})
	return ssoService, ssoHandler
}

// newPropertyService builds the property service and encrypts sensitive
// values an earlier release left in plain text.
func newPropertyService(cfg *config.Config, repo *repository.PropertyRepository, p *platformStage) *service.PropertyService {
	svc := service.NewPropertyService(repo, p.encryptionService, cfg.AWSKMSKeyID)
	if n, err := svc.SealPlaintext(context.Background()); err != nil {
		slog.Error("sensitive properties stored in plain text were not encrypted", "component", "properties", "error", err)
	} else if n > 0 {
		slog.Info("encrypted sensitive properties that were stored in plain text", "component", "properties", "count", n)
	}
	return svc
}

// recordAPIKeyUse notes when and from where a key was last used. It outlives
// the request in ctx, so it cannot slow it down.
func recordAPIKeyUse(ctx context.Context, keys *service.APIKeyManagementService, keyID string) {
	if err := keys.UpdateAPIKeyUsage(context.WithoutCancel(ctx), keyID, auth.ClientIP(ctx)); err != nil {
		slog.WarnContext(ctx, "recording API key use failed", "component", "auth", "error", err)
	}
}
