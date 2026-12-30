package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
)

// StorageMoveGuard refuses uploads to /api/v1 while the storage is being
// moved, so that a client sees why and when to try again. The storage itself
// refuses them, too.
func StorageMoveGuard(paused func() bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		p := strings.TrimPrefix(c.FullPath(), apiPrefix)
		write := c.Request.Method != http.MethodGet && c.Request.Method != http.MethodHead && c.Request.Method != http.MethodOptions
		if write && (p == "/artifacts/upload" || strings.HasPrefix(p, "/artifacts/upload/") || strings.HasSuffix(p, "/api/charts")) && paused() {
			c.Header("Retry-After", "60")
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": storage.ErrWritesPaused.Error(), "code": "storage_move"})
			return
		}
		c.Next()
	}
}
