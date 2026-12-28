package api

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/repository"
)

// respondInternal answers 500 with a fixed message and logs the cause with
// the route and request ID. Never put err.Error() in a response: it carries
// SQL, file paths and internal host names (ASVS 7.4.1).
func respondInternal(c *gin.Context, err error, message string) {
	// Content under a legal hold, refused by the hold check or by the
	// database's own guard: a conflict the caller can understand, not a fault.
	if repository.IsLegalHoldViolation(err) {
		_ = c.Error(err)
		c.JSON(http.StatusConflict, gin.H{"error": handlers.LegalHoldMessage, "code": "legal_hold"})
		return
	}
	if repository.IsPromotedViolation(err) {
		_ = c.Error(err)
		c.JSON(http.StatusConflict, gin.H{"error": handlers.PromotedMessage, "code": "promoted_build"})
		return
	}
	if handlers.RespondReleased(c, err) {
		return
	}
	if message == "" {
		message = "Internal server error"
	}
	_ = c.Error(err)
	slog.ErrorContext(c.Request.Context(), "internal server error", "method", c.Request.Method, "route", c.FullPath(), "response_message", message, "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": message})
}
