package handlers

import (
	"errors"
	"net/http"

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
	backups *service.EncryptedBackupService
}

// NewEncryptionAdminHandler creates a new encryption admin handler
func NewEncryptionAdminHandler(mode string, backups *service.EncryptedBackupService) *EncryptionAdminHandler {
	return &EncryptionAdminHandler{mode: mode, backups: backups}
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
	total, encrypted, err := h.backups.EncryptedFiles(c.Request.Context())
	if err != nil {
		respondInternal(c, err, "Failed to read the encryption status")
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"mode": h.mode, "algorithm": "AES-256-GCM",
		"files": total, "encrypted_files": encrypted,
		"backups_configured": h.backups.Engine() != nil,
	})
}

// ListBackups handles GET /encryption/backups
func (h *EncryptionAdminHandler) ListBackups(c *gin.Context) {
	backups, err := h.backups.ListBackups()
	if err != nil {
		respondInternal(c, err, "Failed to list backups")
		return
	}
	c.JSON(http.StatusOK, gin.H{"backups": backups, "count": len(backups), "configured": h.backups.Engine() != nil})
}

// CreateBackup handles POST /encryption/backups/create: the database and the
// stored files, encrypted.
func (h *EncryptionAdminHandler) CreateBackup(c *gin.Context) {
	m, err := h.backups.BackupDatabase(c.Request.Context())
	if errors.Is(err, service.ErrBackupsNotConfigured) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		respondInternal(c, err, "Failed to create the backup")
		return
	}
	c.JSON(http.StatusOK, m)
}

// VerifyBackup handles POST /encryption/backups/:backup_id/verify: a full
// decrypt, checksum and archive read.
func (h *EncryptionAdminHandler) VerifyBackup(c *gin.Context) {
	id, err := uuid.Parse(c.Param("backup_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid backup ID"})
		return
	}
	engine := h.backups.Engine()
	if engine == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": service.ErrBackupsNotConfigured.Error()})
		return
	}
	if _, err := engine.Get(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Backup not found"})
		return
	}
	var report *backup.VerifyReport
	if report, err = engine.Verify(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusOK, gin.H{"backup_id": id, "overall_pass": false, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"backup_id": id, "overall_pass": true, "report": report})
}
