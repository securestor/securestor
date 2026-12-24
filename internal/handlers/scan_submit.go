package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/service"
)

// respondScanSubmitError answers a request whose scan could not be queued:
// 429 when the tenant already has too many scans waiting, 500 otherwise.
func respondScanSubmitError(c *gin.Context, err error) {
	if errors.Is(err, service.ErrScanQueueFull) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": service.ErrScanQueueFull.Error()})
		return
	}
	respondInternal(c, err, "Failed to schedule scan")
}
