package handlers

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/lib/pq"

	"github.com/securestor/securestor/internal/repository"
	"github.com/securestor/securestor/internal/storage"
)

// RespondInternal is respondInternal for the modules in ee/.
func RespondInternal(c *gin.Context, err error, message string) { respondInternal(c, err, message) }

// respondInternal answers 500 with a fixed message and logs the cause with
// the route and request ID. Never put err.Error() in a response: it carries
// SQL, file paths and internal host names (ASVS 7.4.1).
func respondInternal(c *gin.Context, err error, message string) {
	// Content under a legal hold, refused by the hold check or by the
	// database's own guard: a conflict the caller can understand, not a fault.
	if repository.IsLegalHoldViolation(err) {
		_ = c.Error(err)
		c.JSON(http.StatusConflict, gin.H{"error": LegalHoldMessage, "code": "legal_hold"})
		return
	}
	if repository.IsPromotedViolation(err) {
		_ = c.Error(err)
		c.JSON(http.StatusConflict, gin.H{"error": PromotedMessage, "code": "promoted_build"})
		return
	}
	if RespondReleased(c, err) {
		return
	}
	if errors.Is(err, repository.ErrSameFile) {
		_ = c.Error(err)
		c.JSON(http.StatusForbidden, gin.H{"error": "This file is also kept in a storage zone that files may not leave, so it cannot be uploaded here. Ask an administrator.", "code": "same_file"})
		return
	}
	// A value the database cannot take is the caller's mistake.
	if msg, ok := badInput(err); ok {
		_ = c.Error(err)
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return
	}
	if message == "" {
		message = "Internal server error"
	}
	_ = c.Error(err)
	slog.ErrorContext(c.Request.Context(), "internal server error",
		"method", c.Request.Method, "route", c.FullPath(), "response_message", message, "error", err)
	if storage.OutageNoted(c.Request.Context()) { // the middleware StorageOutage makes it a 503
		c.JSON(http.StatusInternalServerError, gin.H{"error": message + ": the storage of these files does not answer now. Try again later", "code": "storage_unavailable"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": message})
}

// RespondReleased answers 409 and names the release when err says that a product
// release protects the content. Otherwise it answers nothing and returns false.
func RespondReleased(c *gin.Context, err error) bool {
	released := repository.ReleaseViolation(err)
	if released == nil {
		return false
	}
	_ = c.Error(err)
	c.JSON(http.StatusConflict, gin.H{"error": released.Error(), "code": "release_protected"})
	return true
}

// badInput recognises database errors that only a request's values can cause.
func badInput(err error) (string, bool) {
	var pqErr *pq.Error
	if !errors.As(err, &pqErr) {
		return "", false
	}
	switch pqErr.Code {
	case "22021", "22P05": // not in the repertoire; untranslatable (\u0000 in JSON)
		return "The request contains a character that cannot be stored or searched for (such as a null byte).", true
	case "2201W", "2201X":
		return "limit and offset cannot be negative.", true
	}
	return "", false
}

// PromotedMessage tells the caller why an upload cannot replace content.
const PromotedMessage = "This version belongs to a promoted build, so its content cannot be replaced. Upload it as a new version."

// LegalHoldMessage tells the caller why content cannot be deleted or replaced.
const LegalHoldMessage = "This content is under a legal hold and cannot be deleted or replaced until the hold is released."
