# Multi-Method Authentication Integration Guide

This guide demonstrates how to integrate all the implemented authentication methods (OIDC, OAuth2, API Keys, and SCIM) into your SecureStore application.

## Authentication Methods Implemented

### 1. OIDC User Authentication
- **Purpose**: Web UI user authentication via Identity Provider (Keycloak, Auth0, etc.)
- **Flow**: Authorization Code Flow with PKCE
- **Token Storage**: Session cookies + Redis
- **Refresh Token**: Automatic rotation via OIDC provider

### 2. OAuth2 Client Credentials (M2M)
- **Purpose**: Machine-to-machine authentication for services
- **Flow**: Client Credentials Grant
- **Token Type**: Bearer tokens with configurable expiry
- **Scopes**: Fine-grained permissions (e.g., `artifact_read`, `scan`, `admin`)

### 3. API Keys (M2M)
- **Purpose**: Long-lived credentials for external integrations
- **Format**: `keyID.secret` (e.g., `sk_12345.abc123...`)
- **Storage**: bcrypt hashed in database
- **Scopes**: Same scope system as OAuth2

### 4. SCIM Group Mapping
- **Purpose**: Automatic role assignment based on IdP groups
- **Integration**: Processes OIDC claims during authentication
- **Configuration**: Flexible group-to-role mapping rules

## Database Schema

All required tables are created by the migration script:

```sql
-- Run this migration
psql -d securestor -f migrations/010_oauth2_m2m_support.sql
```

Key tables:
- `oauth2_clients`: OAuth2 client credentials
- `api_keys`: API key storage with hashed secrets
- `refresh_tokens_store`: Refresh token rotation storage
- `scim_user_groups`: User group mappings from IdP
- `scim_settings`: SCIM configuration

## Service Initialization

```go
// Initialize all authentication services
oidcService, err := auth.NewOIDCService(&models.OIDCConfig{
    IssuerURL:     "https://keycloak.example.com/realms/securestor",
    ClientID:      "securestor-frontend",
    ClientSecret:  "your-client-secret",
    RedirectURL:   "http://localhost:8080/auth/callback",
    PostLogoutURL: "http://localhost:8080/",
    Scopes:        []string{"openid", "profile", "email", "groups"},
}, logger)

oauth2Service := auth.NewOAuth2Service(db, logger)
apikeyService := auth.NewAPIKeyService(db, logger)
refreshTokenService := auth.NewRefreshTokenService(db, logger)
scimService := auth.NewSCIMService(db, logger)

// Initialize middleware with multi-auth support
jwtMiddleware := middleware.NewJWTMiddleware(oidcService, redisClient, logger)
```

## Route Protection Examples

### Basic Authentication (Any Method)
```go
// Accepts OIDC users, OAuth2 clients, or API keys
r.GET("/api/artifacts", jwtMiddleware.AuthRequired(), handler)
```

### Role-Based Access
```go
// Only users/clients with admin role
r.POST("/api/admin", 
    jwtMiddleware.AuthRequired(),
    jwtMiddleware.RequireRole("admin"),
    adminHandler)
```

### Scope-Based Access (M2M)
```go
// Only OAuth2 clients or API keys with specific scope
r.POST("/api/scan", 
    jwtMiddleware.AuthRequired(),
    jwtMiddleware.RequireScope("scan"),
    scanHandler)
```

### Combined Role and Scope
```go
// Either admin role OR artifact_admin scope
r.PUT("/api/artifacts/:id", 
    jwtMiddleware.AuthRequired(),
    jwtMiddleware.RequireRoleOrScope([]string{"admin"}, []string{"artifact_admin"}),
    updateArtifactHandler)
```

### M2M Only Access
```go
// Only machine-to-machine authentication
r.POST("/api/internal/sync", 
    jwtMiddleware.AuthRequired(),
    func(c *gin.Context) {
        authCtx := middleware.GetAuthContext(c)
        if !authCtx.IsM2M() {
            c.JSON(http.StatusForbidden, gin.H{"error": "M2M authentication required"})
            c.Abort()
            return
        }
        c.Next()
    },
    syncHandler)
```

## API Endpoints

### OIDC Authentication
```
POST /auth/login           # Initiate OIDC login
GET  /auth/callback        # OIDC callback handler
POST /auth/logout          # Logout and cleanup
GET  /auth/me              # Get current user info
POST /auth/refresh         # Refresh OIDC tokens
```

### OAuth2 Client Management (Admin Only)
```
POST   /oauth2/clients     # Create OAuth2 client
GET    /oauth2/clients     # List clients
PUT    /oauth2/clients/:id # Update client
DELETE /oauth2/clients/:id # Delete client
```

### OAuth2 Token Endpoint
```
POST /oauth/token          # Get access token (client credentials)
```

### API Key Management
```
POST   /api-keys           # Create API key
GET    /api-keys           # List user's API keys
DELETE /api-keys/:id       # Revoke API key
```

### Refresh Token Management
```
GET    /refresh-tokens              # List user's refresh tokens
DELETE /refresh-tokens              # Revoke all user tokens
DELETE /refresh-tokens/session/:id  # Revoke session tokens
GET    /admin/refresh-tokens/stats  # Token statistics (admin)
POST   /admin/refresh-tokens/cleanup # Cleanup expired tokens (admin)
```

### SCIM Group Mapping
```
GET  /scim/my-groups           # User's current groups
GET  /scim/admin/config        # Group mapping config (admin)
PUT  /scim/admin/config        # Update mapping config (admin)
GET  /scim/admin/stats         # Group mapping stats (admin)
POST /scim/admin/test          # Test group mapping (admin)
```

## Authentication Examples

### 1. Web UI User (OIDC)
```bash
# Login via web browser or redirect
curl -X POST http://localhost:8080/auth/login \\
  -H "Content-Type: application/json" \\
  -d '{"redirect_uri": "/dashboard"}'

# Use session cookie for subsequent requests
curl -X GET http://localhost:8080/api/artifacts \\
  -H "Cookie: session=<session_id>"
```

### 2. OAuth2 Client Credentials
```bash
# Get access token
TOKEN=$(curl -X POST http://localhost:8080/oauth/token \\
  -H "Content-Type: application/x-www-form-urlencoded" \\
  -d "grant_type=client_credentials&client_id=scanner-service&client_secret=secret123&scope=scan artifact_read" \\
  | jq -r '.access_token')

# Use Bearer token
curl -X GET http://localhost:8080/api/artifacts \\
  -H "Authorization: Bearer $TOKEN"
```

### 3. API Key Authentication
```bash
# Create API key (authenticated user)
RESPONSE=$(curl -X POST http://localhost:8080/api-keys \\
  -H "Cookie: session=<session_id>" \\
  -H "Content-Type: application/json" \\
  -d '{"name": "CI/CD Pipeline", "scopes": ["artifacts:read", "security:scan"], "expires_in_days": 90}')

API_KEY=$(echo $RESPONSE | jq -r '.api_key')

# Use API key
curl -X GET http://localhost:8080/api/artifacts \\
  -H "X-API-Key: $API_KEY"
```

## SCIM Group Mapping Configuration

### Example Configuration
```json
{
  "group_role_mapping": {
    "SecureStore-Admins": ["admin", "artifact_admin"],
    "SecureStore-Developers": ["developer", "artifact_read"],
    "SecureStore-Auditors": ["auditor"],
    "CN=SecureStore-DevOps,OU=Groups,DC=company,DC=com": ["developer", "scan"]
  },
  "enable_user_provisioning": true,
  "enable_group_mapping": true,
  "group_claim_name": "groups",
  "group_format": "name"
}
```

### Update SCIM Configuration
```bash
curl -X PUT http://localhost:8080/scim/admin/config \\
  -H "Cookie: session=<admin_session>" \\
  -H "Content-Type: application/json" \\
  -d '{
    "group_role_mapping": {
      "DevOps-Team": ["developer", "scan"],
      "Security-Team": ["admin", "auditor"]
    },
    "group_claim_name": "memberOf"
  }'
```

## Security Considerations

### Token Security
- **OIDC**: Secure httpOnly cookies with CSRF protection
- **OAuth2**: Short-lived Bearer tokens (1 hour default)
- **API Keys**: bcrypt hashed storage, rate limiting recommended
- **Refresh Tokens**: Automatic rotation with family tracking

### Scope System
- **Fine-grained permissions**: `artifact_read`, `artifact_admin`, `scan`, `admin`
- **Least privilege**: Grant minimum required scopes
- **Regular auditing**: Monitor scope usage and access patterns

### SCIM Security
- **Group validation**: Only mapped groups grant roles
- **Fallback roles**: Users get 'user' role if no groups match
- **Non-blocking**: Group mapping failures don't prevent authentication

## Monitoring and Auditing

### Token Statistics
```bash
# Get refresh token statistics
curl -X GET http://localhost:8080/admin/refresh-tokens/stats \\
  -H "Cookie: session=<admin_session>"

# Response:
{
  "total_tokens": 150,
  "active_tokens": 120,
  "expired_tokens": 30,
  "tokens_by_user": {...},
  "tokens_by_client": {...}
}
```

### Group Mapping Statistics
```bash
# Get SCIM group mapping statistics
curl -X GET http://localhost:8080/scim/admin/stats \\
  -H "Cookie: session=<admin_session>"

# Response:
{
  "total_users_with_groups": 50,
  "group_distribution": {
    "SecureStore-Developers": 25,
    "SecureStore-Admins": 5
  },
  "role_distribution": {
    "developer": 25,
    "admin": 5,
    "auditor": 3
  }
}
```

## Testing Authentication Methods

### Test SCIM Group Mapping
```bash
curl -X POST http://localhost:8080/scim/admin/test \\
  -H "Cookie: session=<admin_session>" \\
  -H "Content-Type: application/json" \\
  -d '{
    "claims": {
      "groups": ["SecureStore-Developers", "SecureStore-Auditors"],
      "sub": "test-user",
      "email": "test@example.com"
    }
  }'

# Response:
{
  "extracted_groups": ["SecureStore-Developers", "SecureStore-Auditors"],
  "mapped_roles": ["developer", "artifact_read", "auditor"]
}
```

## Migration from Basic Auth

1. **Phase 1**: Deploy with all auth methods enabled
2. **Phase 2**: Migrate existing users to OIDC
3. **Phase 3**: Create OAuth2 clients for services
4. **Phase 4**: Replace service passwords with API keys
5. **Phase 5**: Configure SCIM group mapping
6. **Phase 6**: Remove legacy authentication

This comprehensive system provides enterprise-grade authentication with support for both human users and machine-to-machine communication while maintaining security best practices.