package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/backup"
	"github.com/securestor/securestor/internal/service"
)

// EncryptionAdminHandler shows how stored files are encrypted and manages the
// encrypted backups of the installation. Platform administrators only (see
// the tenant guard).
//
// Every file has its own key, wrapped by the key encryption key of the
// installation's KMS. There is nothing to rotate here: AWS KMS rotates its key
// by itself, and a local master key cannot be replaced yet.
type EncryptionAdminHandler struct {
	mode    string // local, aws or mock
	encrypt bool   // whether new files are encrypted
	backups *service.EncryptedBackupService
}

// NewEncryptionAdminHandler creates a new encryption admin handler
func NewEncryptionAdminHandler(mode string, encrypt bool, backups *service.EncryptedBackupService) *EncryptionAdminHandler {
	return &EncryptionAdminHandler{mode: mode, encrypt: encrypt, backups: backups}
}

// RegisterRoutes registers encryption admin routes
func (h *EncryptionAdminHandler) RegisterRoutes(router *gin.RouterGroup) {
	router.GET("/status", h.GetStatus)
	router.GET("/backups", h.ListBackups)
	router.POST("/backups/create", h.CreateBackup)
	router.POST("/backups/:backup_id/verify", h.VerifyBackup)
}

// GetStatus handles GET /encryption/status
func (h *EncryptionAdminHandler) GetStatus(c *gin.Context) {
	files, err := h.backups.EncryptedFiles(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to read the encryption status")
		return
	}
	backups, err := h.backups.Status(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to read the backup status")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"mode": strings.ToLower(h.mode), "algorithm": "AES-256-GCM", "encrypt_new_files": h.encrypt,
		"files": files.Total, "encrypted_files": files.Encrypted, "unknown_files": files.Unknown,
		"backups": backups,
	})
}

// ListBackups handles GET /encryption/backups
func (h *EncryptionAdminHandler) ListBackups(c *gin.Context) {
	backups, err := h.backups.ListBackups(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to list backups")
		return
	}
	c.JSON(http.StatusOK, gin.H{"backups": backups, "count": len(backups)})
}

// CreateBackup handles POST /encryption/backups/create. A backup can take
// hours, so it runs on after the answer; GET /encryption/status tells when it
// has finished.
func (h *EncryptionAdminHandler) CreateBackup(c *gin.Context) {
	run, err := h.backups.StartBackup(c.Request.Context())
	h.started(c, run, err)
}

// VerifyBackup handles POST /encryption/backups/:backup_id/verify: a full
// decrypt, checksum and archive read. It runs on after the answer; the list of
// backups shows the result.
func (h *EncryptionAdminHandler) VerifyBackup(c *gin.Context) {
	id, err := uuid.Parse(c.Param("backup_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid backup ID"})
		return
	}
	run, err := h.backups.StartCheck(c.Request.Context(), id)
	h.started(c, run, err)
}

func (h *EncryptionAdminHandler) started(c *gin.Context, run uuid.UUID, err error) {
	switch {
	case errors.Is(err, service.ErrBackupsNotConfigured):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
	case errors.Is(err, service.ErrBackupNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Backup not found"})
	case errors.Is(err, backup.ErrBusy):
		c.JSON(http.StatusConflict, gin.H{"error": "A backup or a check is already running", "code": "backup_running"})
	case err != nil:
		respondInternal(c, err, "Failed to start")
	default:
		c.JSON(http.StatusAccepted, gin.H{"run_id": run, "status": backup.RunRunning})
	}
}
