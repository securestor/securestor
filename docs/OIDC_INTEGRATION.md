# OIDC Authentication Integration Guide

This guide shows how to integrate OIDC authentication with Keycloak into the SecureStor API.

## Overview

The OIDC integration provides:
- **Authentication**: Login/logout via Keycloak OIDC provider
- **Authorization**: Role-based access control (RBAC) with permissions
- **Session Management**: Redis-based server-side session storage
- **JWT Middleware**: Token validation for API protection
- **Route Protection**: Authentication and authorization middleware

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Frontend      │    │   SecureStor    │    │   Keycloak      │
│   (React)       │    │   API           │    │   (OIDC)        │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         │ 1. POST /auth/login   │                       │
         │─────────────────────→ │                       │
         │                       │                       │
         │ 2. auth_url + state   │                       │
         │ ←─────────────────────│                       │
         │                       │                       │
         │ 3. Redirect to Keycloak                       │
         │─────────────────────────────────────────────→ │
         │                       │                       │
         │ 4. User authenticates │                       │
         │ ←─────────────────────────────────────────────│
         │                       │                       │
         │ 5. Callback with code │                       │
         │─────────────────────→ │ 6. Exchange code      │
         │                       │─────────────────────→ │
         │                       │                       │
         │                       │ 7. ID + Access tokens │
         │                       │ ←─────────────────────│
         │                       │                       │
         │ 8. Session cookie     │                       │
         │ ←─────────────────────│                       │
         │                       │                       │
         │ 9. API calls with     │                       │
         │    session cookie     │                       │
         │─────────────────────→ │                       │
```

## Components

### 1. OIDC Service (`internal/auth/oidc_service.go`)
Handles OpenID Connect interactions with Keycloak:
- Token exchange and validation
- User info retrieval
- Token refresh
- Logout URL generation

### 2. JWT Middleware (`internal/middleware/jwt_middleware.go`)
Provides authentication and authorization middleware:
- `AuthRequired()`: Validates tokens and creates auth context
- `RequireRole()`: Enforces role-based access
- `RequirePermission()`: Enforces permission-based access
- Session management with Redis

### 3. Auth Handler (`internal/handlers/auth_handler.go`)
HTTP handlers for authentication endpoints:
- `POST /api/v1/auth/login`: Initiate OIDC flow
- `GET /api/v1/auth/callback`: Handle OIDC callback
- `POST /api/v1/auth/logout`: Logout user
- `POST /api/v1/auth/refresh`: Refresh tokens
- `GET /api/v1/me`: Get current user info

### 4. RBAC Service (`internal/service/rbac_service.go`)
Role-based access control operations:
- Permission checking
- Role management
- User-role assignments
- Database integration

### 5. Route Protection (`internal/routes/auth_routes.go`)
Configures protected routes with different access levels:
- Public routes (login, callback)
- Authenticated routes (requires valid session)
- Role-based routes (admin, developer, auditor)
- Permission-based routes (fine-grained access)

## Database Schema

The RBAC system uses these tables (created by the schema baseline in `internal/database/migrations.go`):

```sql
-- Core RBAC tables
users                 -- User accounts linked to OIDC subjects
roles                 -- System roles (admin, developer, auditor, user)
permissions           -- Granular permissions (resource:action)
user_roles            -- User-role assignments
role_permissions      -- Role-permission assignments
user_sessions         -- Session tracking

-- Convenience views
user_permissions_view -- All permissions for a user
user_role_view        -- All roles for a user (with expiration)
```

## Test Users

Keycloak realm includes these test users:

| Username | Password | Email | Roles |
|----------|----------|-------|--------|
| admin | admin123 | admin@securestor.local | admin |
| developer | dev123 | developer@securestor.local | developer |
| auditor | audit123 | auditor@securestor.local | auditor |
| user | user123 | user@securestor.local | user |

## API Endpoints

### Authentication Endpoints
```
POST /api/v1/auth/login     - Initiate OIDC login flow
GET  /api/v1/auth/callback  - Handle OIDC callback
POST /api/v1/auth/logout    - Logout user
POST /api/v1/auth/refresh   - Refresh access token
GET  /api/v1/me             - Get current user info (protected)
```

### Protected Endpoints by Role

#### Admin Only
```
GET  /api/v1/admin/users            - List users
POST /api/v1/admin/users/:id/roles  - Assign role to user
DEL  /api/v1/admin/users/:id/roles/:roleId - Remove role from user
GET  /api/v1/admin/roles            - List roles
POST /api/v1/admin/roles            - Create role
GET  /api/v1/admin/permissions      - List permissions
POST /api/v1/admin/permissions      - Create permission
```

#### Developer/Admin
```
GET  /api/v1/dev/artifacts    - Get artifacts
POST /api/v1/dev/artifacts    - Upload artifact
DEL  /api/v1/dev/artifacts/:id - Delete artifact
```

#### Auditor/Developer/Admin
```
GET  /api/v1/audit/scans                      - Get scans
GET  /api/v1/audit/compliance                 - Get compliance
POST /api/v1/audit/compliance/reports         - Create compliance report
```

#### Permission-Based
```
GET  /api/v1/secure/artifacts/read    - Requires: artifacts:read
POST /api/v1/secure/artifacts/write   - Requires: artifacts:write
DEL  /api/v1/secure/artifacts/delete  - Requires: artifacts:delete
GET  /api/v1/secure/scans/read        - Requires: scans:read
POST /api/v1/secure/scans/write       - Requires: scans:write
GET  /api/v1/secure/compliance/read   - Requires: compliance:read
POST /api/v1/secure/compliance/write  - Requires: compliance:write
```

## Integration Steps

### 1. Database Setup
```bash
# Apply the schema (the API server also does this at start unless MIGRATE_ON_START=false)
go run ./cmd/migrate -db "postgres://securestor:PASSWORD@localhost:5432/securestor?sslmode=disable" up
```

### 2. Start Services
```bash
# Start Keycloak and supporting services
docker-compose up -d

# Verify Keycloak is running
curl http://localhost:8090/realms/securestor/.well-known/openid_configuration
```

### 3. Integration Code
```go
package main

import (
    "database/sql"
    "log"
    "os"
    
    "github.com/gin-gonic/gin"
    "github.com/go-redis/redis/v8"
    _ "github.com/lib/pq"
    
    "github.com/securestor/securestor/internal/routes"
)

func main() {
    logger := log.New(os.Stdout, "[SECURESTOR-AUTH] ", log.LstdFlags)
    
    // Initialize database
    db, err := sql.Open("postgres", 
        "postgres://securestor:securestor@localhost:5432/securestor?sslmode=disable")
    if err != nil {
        logger.Fatalf("Failed to connect to database: %v", err)
    }
    defer db.Close()
    
    // Initialize Redis
    redisClient := redis.NewClient(&redis.Options{
        Addr: "localhost:6379",
        DB:   0,
    })
    
    // Initialize Gin router
    router := gin.Default()
    
    // Add CORS for frontend
    router.Use(func(c *gin.Context) {
        c.Writer.Header().Set("Access-Control-Allow-Origin", "http://localhost:3000")
        c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
        c.Writer.Header().Set("Access-Control-Allow-Headers", 
            "Content-Type, Authorization, X-Requested-With")
        c.Writer.Header().Set("Access-Control-Allow-Methods", 
            "GET, POST, PUT, DELETE, OPTIONS")
        
        if c.Request.Method == "OPTIONS" {
            c.AbortWithStatus(204)
            return
        }
        c.Next()
    })
    
    // Initialize authentication system
    jwtMiddleware, _, err := routes.InitializeAuth(router, db, redisClient, logger)
    if err != nil {
        logger.Fatalf("Failed to initialize authentication: %v", err)
    }
    
    // Protect existing API routes
    apiGroup := router.Group("/api/v1")
    apiGroup.Use(jwtMiddleware.AuthRequired())
    {
        // Your existing routes here
        // apiGroup.GET("/artifacts", artifactHandler.GetArtifacts)
        // apiGroup.POST("/scans", scanHandler.CreateScan)
        // etc.
    }
    
    // Start server
    logger.Println("SecureStor API with OIDC authentication starting on :8080")
    router.Run(":8080")
}
```

### 4. Frontend Integration

#### Login Flow
```javascript
// 1. Initiate login
const loginResponse = await fetch('/api/v1/auth/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ redirect_uri: '/dashboard' })
});
const { auth_url } = await loginResponse.json();

// 2. Redirect to Keycloak
window.location.href = auth_url;

// 3. Handle callback (in your callback route)
const callbackResponse = await fetch('/api/v1/auth/callback?' + 
  new URLSearchParams(window.location.search));
const { success, redirect_url } = await callbackResponse.json();

if (success) {
  window.location.href = redirect_url;
}
```

#### API Calls
```javascript
// Subsequent API calls will automatically include session cookie
const response = await fetch('/api/v1/me', {
  credentials: 'include' // Important for session cookies
});
const userInfo = await response.json();
```

#### Logout
```javascript
const logoutResponse = await fetch('/api/v1/auth/logout', {
  method: 'POST',
  credentials: 'include'
});
const { logout_url } = await logoutResponse.json();

// Redirect to Keycloak logout
if (logout_url) {
  window.location.href = logout_url;
}
```

## Testing

### 1. Test Authentication Flow
```bash
# 1. Initiate login
curl -X POST http://localhost:8080/api/v1/auth/login

# 2. Follow auth_url in browser, login with test user

# 3. Test protected endpoint
curl -X GET http://localhost:8080/api/v1/me \
     -H "Cookie: session_id=<session_id_from_callback>"
```

### 2. Test Role-Based Access
```bash
# Login as admin user, then test admin endpoint
curl -X GET http://localhost:8080/api/v1/admin/users \
     -H "Cookie: session_id=<admin_session_id>"

# Try with non-admin user (should get 403)
curl -X GET http://localhost:8080/api/v1/admin/users \
     -H "Cookie: session_id=<user_session_id>"
```

### 3. Test Permission-Based Access
```bash
# Test permission-protected endpoint
curl -X GET http://localhost:8080/api/v1/secure/artifacts/read \
     -H "Cookie: session_id=<session_id>"
```

## Configuration

### Environment Variables
```bash
# OIDC Configuration (optional, defaults provided)
OIDC_ISSUER_URL=http://localhost:8090/realms/securestor
OIDC_CLIENT_ID=securestor-api
OIDC_CLIENT_SECRET=securestor-api-secret-key-2024
OIDC_REDIRECT_URL=http://localhost:8080/api/v1/auth/callback
OIDC_POST_LOGOUT_URL=http://localhost:3000

# Database
DATABASE_URL=postgres://securestor:securestor@localhost:5432/securestor

# Redis
REDIS_URL=redis://localhost:6379/0
```

### Production Considerations

1. **Security**:
   - Set `secure: true` for cookies (HTTPS only)
   - Use proper OIDC client secrets
   - Configure CORS properly
   - Enable rate limiting

2. **Performance**:
   - Configure Redis session expiration
   - Set up Redis clustering for HA
   - Monitor token refresh patterns

3. **Monitoring**:
   - Log authentication events
   - Monitor failed login attempts
   - Track session durations
   - Alert on security events

4. **High Availability**:
   - Run multiple Keycloak instances
   - Use Redis Sentinel or Cluster
   - Configure proper health checks

## Troubleshooting

### Common Issues

1. **"Invalid state" error**: 
   - Check Redis connection
   - Verify state parameter handling

2. **"Failed to verify ID token"**:
   - Check Keycloak connectivity
   - Verify client configuration
   - Check token expiration

3. **"Authentication required"**:
   - Verify session cookie
   - Check Redis session storage
   - Validate token format

4. **"Insufficient permissions"**:
   - Check user roles in database
   - Verify RBAC configuration
   - Review permission mappings

### Debug Commands
```bash
# Check Keycloak health
curl http://localhost:8090/health

# Check Redis connection
redis-cli ping

# Check database tables
psql -h localhost -U securestor -d securestor -c "\\dt"

# View user permissions
psql -h localhost -U securestor -d securestor -c "SELECT * FROM user_permissions_view WHERE user_id = 1;"
```

## Summary

This OIDC integration provides enterprise-grade authentication and authorization for SecureStor:

✅ **Complete OIDC flow** with Keycloak integration
✅ **JWT token validation** with Redis session storage  
✅ **Role-based access control** with database-backed RBAC
✅ **Permission-based authorization** for fine-grained control
✅ **Session management** with automatic token refresh
✅ **Route protection** with middleware
✅ **Test users and realm** for development
✅ **Production-ready** architecture

The system is now ready to protect your SecureStor API endpoints with robust authentication and authorization.