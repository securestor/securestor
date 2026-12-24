package middleware

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// GinJWTAuth is a Gin middleware adapter for JWT authentication
type GinJWTAuth struct {
	jwtAuth *JWTAuth
	apiKeys APIKeyValidator // optional: accept API keys as bearer tokens
}

// NewGinJWTAuth creates a new Gin JWT authentication middleware
func NewGinJWTAuth(jwtAuth *JWTAuth) *GinJWTAuth {
	return &GinJWTAuth{
		jwtAuth: jwtAuth,
	}
}

// AuthenticateToken validates a raw JWT for transports that cannot use the Gin middleware, such as WebSocket upgrades.
func (m *GinJWTAuth) AuthenticateToken(tokenString string) (*AuthContext, error) {
	claims, err := m.jwtAuth.validateToken(tokenString)
	if err != nil {
		return nil, err
	}
	userID, err := uuid.Parse(claims.UserID)
	if err != nil {
		return nil, fmt.Errorf("invalid user ID in token")
	}
	tenantID, err := uuid.Parse(claims.TenantID)
	if err != nil {
		return nil, fmt.Errorf("invalid tenant ID in token")
	}
	return &AuthContext{UserID: userID, TenantID: tenantID, Username: claims.Username, Email: claims.Email, IsAdmin: claims.IsAdmin}, nil
}

// RequireAuth is Gin middleware that requires valid JWT authentication
func (m *GinJWTAuth) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Bearer header (API clients) or the HttpOnly session cookie (browsers)
		tokenString, fromCookie := RequestToken(c.Request)
		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Authentication required"})
			c.Abort()
			return
		}
		if fromCookie && !CSRFValid(c.Request) {
			c.JSON(http.StatusForbidden, gin.H{"error": "Missing or invalid CSRF token"})
			c.Abort()
			return
		}
		if !fromCookie && looksLikeAPIKey(tokenString) {
			if m.authenticateAPIKey(c, tokenString) {
				c.Next()
			}
			return
		}

		// Parse and validate token
		claims, err := m.jwtAuth.validateToken(tokenString)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token: " + err.Error()})
			c.Abort()
			return
		}

		// Parse UserID from string to UUID
		userID, err := uuid.Parse(claims.UserID)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid user ID in token"})
			c.Abort()
			return
		}

		// Parse TenantID from string to UUID
		tenantID, err := uuid.Parse(claims.TenantID)
		if err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid tenant ID in token"})
			c.Abort()
			return
		}

		setLogPrincipal(c, tenantID.String(), userID.String())

		// Set auth context in Gin context
		c.Set("user_id", userID)
		c.Set("tenant_id", tenantID)
		c.Set("username", claims.Username)
		c.Set("email", claims.Email)
		c.Set("is_admin", claims.IsAdmin)
		if claims.CI != nil {
			c.Set(ContextCIIdentity, claims.CI)
		}

		c.Next()
	}
}

// RequireAdmin is Gin middleware that requires admin privileges
func (m *GinJWTAuth) RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		// First check authentication
		m.RequireAuth()(c)
		if c.IsAborted() {
			return
		}

		// Then check if user is admin
		isAdmin, exists := c.Get("is_admin")
		if !exists || !isAdmin.(bool) {
			c.JSON(http.StatusForbidden, gin.H{"error": "Admin privileges required"})
			c.Abort()
			return
		}

		c.Next()
	}
}

// OptionalAuth is Gin middleware that optionally validates authentication
// Continues even if authentication fails, but sets context if token is valid
func (m *GinJWTAuth) OptionalAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		tokenString, fromCookie := RequestToken(c.Request)
		if tokenString != "" && (!fromCookie || CSRFValid(c.Request)) {
			claims, err := m.jwtAuth.validateToken(tokenString)
			if err == nil {
				userID, _ := uuid.Parse(claims.UserID)
				tenantID, _ := uuid.Parse(claims.TenantID)

				c.Set("user_id", userID)
				c.Set("tenant_id", tenantID)
				c.Set("username", claims.Username)
				c.Set("email", claims.Email)
				c.Set("is_admin", claims.IsAdmin)
			}
		}

		c.Next()
	}
}
