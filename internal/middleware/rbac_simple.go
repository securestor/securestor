package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// RequireRole is a generic middleware that requires specific roles
// Usage: RequireRole("admin", "super_admin")
func RequireRole(allowedRoles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Check if user is authenticated
		userID, exists := c.Get("user_id")
		if !exists || userID == nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error":   "authentication_required",
				"message": "You must be logged in to access this resource",
			})
			c.Abort()
			return
		}

		// Get user's role from context (should be set by auth middleware)
		userRole, exists := c.Get("role")
		if !exists {
			// Fallback: check is_admin flag
			isAdmin, exists := c.Get("is_admin")
			if exists && isAdmin.(bool) {
				userRole = "admin"
			} else {
				userRole = "user"
			}
		}

		roleStr := userRole.(string)

		// Check if user's role is in the allowed list
		for _, allowedRole := range allowedRoles {
			if roleStr == allowedRole {
				c.Next()
				return
			}
		}

		// Role not allowed
		c.JSON(http.StatusForbidden, gin.H{
			"error":   "insufficient_permissions",
			"message": "This action requires one of the following roles: " + joinRoles(allowedRoles),
		})
		c.Abort()
	}
}

// Helper function to join roles for error message
func joinRoles(roles []string) string {
	if len(roles) == 0 {
		return ""
	}
	if len(roles) == 1 {
		return roles[0]
	}

	result := roles[0]
	for i := 1; i < len(roles)-1; i++ {
		result += ", " + roles[i]
	}
	result += " or " + roles[len(roles)-1]
	return result
}

// RequirePermission is a middleware that checks for specific permissions
// This is more fine-grained than role-based access
func RequirePermission(permission string) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Check if user is authenticated
		userID, exists := c.Get("user_id")
		if !exists || userID == nil {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error":   "authentication_required",
				"message": "You must be logged in to access this resource",
			})
			c.Abort()
			return
		}

		// Get user's permissions from context (should be set by auth middleware)
		permissions, exists := c.Get("permissions")
		if !exists {
			// Check if admin (admins have all permissions)
			isAdmin, exists := c.Get("is_admin")
			if exists && isAdmin.(bool) {
				c.Next()
				return
			}

			c.JSON(http.StatusForbidden, gin.H{
				"error":   "insufficient_permissions",
				"message": "Permission required: " + permission,
			})
			c.Abort()
			return
		}

		// Check if user has the required permission
		permissionList, ok := permissions.([]string)
		if !ok {
			c.JSON(http.StatusInternalServerError, gin.H{
				"error": "invalid_permissions_format",
			})
			c.Abort()
			return
		}

		for _, p := range permissionList {
			if p == permission || p == "*" {
				c.Next()
				return
			}
		}

		c.JSON(http.StatusForbidden, gin.H{
			"error":   "insufficient_permissions",
			"message": "Permission required: " + permission,
		})
		c.Abort()
	}
}
