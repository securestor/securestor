package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// isAdminRequest checks if the standard http.Request is from an admin user
// This checks the auth context set by JWT middleware
func isAdminRequest(r *http.Request) bool {
	// Try to get is_admin from context (set by JWT middleware)
	ctx := r.Context()
	if isAdmin := ctx.Value("is_admin"); isAdmin != nil {
		if adminBool, ok := isAdmin.(bool); ok {
			return adminBool
		}
	}

	// Alternative: check if user has admin role
	if role := ctx.Value("role"); role != nil {
		if roleStr, ok := role.(string); ok {
			return roleStr == "admin" || roleStr == "super_admin"
		}
	}

	return false
}

// isAdminRequestGin checks if the Gin request is from an admin user
// This checks the auth context set by JWT middleware
func isAdminRequestGin(c *gin.Context) bool {
	// Try to get is_admin from context (set by JWT middleware)
	if isAdmin, exists := c.Get("is_admin"); exists {
		if adminBool, ok := isAdmin.(bool); ok {
			return adminBool
		}
	}

	// Alternative: check if user has admin role
	if role, exists := c.Get("role"); exists {
		if roleStr, ok := role.(string); ok {
			return roleStr == "admin" || roleStr == "super_admin"
		}
	}

	return false
}
