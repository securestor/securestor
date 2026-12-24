package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/encrypt"
	"github.com/securestor/securestor/internal/service"
)

// EncryptionAdminHandler handles encryption administration endpoints (Gin version)
type EncryptionAdminHandler struct {
	tmkService             *encrypt.TMKService
	rewrapService          *encrypt.RewrapService
	encryptedBackupService *service.EncryptedBackupService
}

// NewEncryptionAdminHandler creates a new encryption admin handler
func NewEncryptionAdminHandler(
	tmkService *encrypt.TMKService,
	rewrapService *encrypt.RewrapService,
	encryptedBackupService *service.EncryptedBackupService,
) *EncryptionAdminHandler {
	return &EncryptionAdminHandler{
		tmkService:             tmkService,
		rewrapService:          rewrapService,
		encryptedBackupService: encryptedBackupService,
	}
}

// RegisterRoutes registers encryption admin routes (Gin version)
func (h *EncryptionAdminHandler) RegisterRoutes(router *gin.RouterGroup) {
	// TMK management routes
	tmkGroup := router.Group("/tmk")
	{
		tmkGroup.GET("/status", h.GetTMKStatus)
		tmkGroup.POST("/rotate", h.RotateTMK)
		tmkGroup.POST("/export", h.ExportTMK)
	}

	// Re-wrap management routes
	rewrapGroup := router.Group("/rewrap")
	{
		rewrapGroup.GET("", h.ListRewrapJobs)
		rewrapGroup.POST("/start", h.StartRewrap)
		rewrapGroup.GET("/:job_id/status", h.GetRewrapStatus)
		rewrapGroup.POST("/:job_id/cancel", h.CancelRewrap)
	}

	// Backup management routes
	backupGroup := router.Group("/backups")
	{
		backupGroup.GET("", h.ListBackups)
		backupGroup.POST("/create", h.CreateBackup)
		backupGroup.POST("/keys/create", h.CreateKeyBackup)
		backupGroup.POST("/:backup_id/verify", h.VerifyBackup)
		backupGroup.POST("/:backup_id/restore", h.RestoreBackup)
		backupGroup.POST("/:backup_id/test-restore", h.TestRestore)
	}
}

// GetTMKStatus returns the TMK status for a tenant
func (h *EncryptionAdminHandler) GetTMKStatus(c *gin.Context) {
	tenantIDStr := c.Query("tenant_id")
	if tenantIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id query parameter is required"})
		return
	}

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	status, err := h.tmkService.GetTMKStatus(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "failed to get TMK status")
		return
	}

	c.JSON(http.StatusOK, status)
}

// RotateTMK rotates the tenant master key
func (h *EncryptionAdminHandler) RotateTMK(c *gin.Context) {
	var req struct {
		TenantID string `json:"tenant_id" binding:"required"`
		KMSKeyID string `json:"kms_key_id,omitempty"`
		Reason   string `json:"reason"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	// Get user ID from JWT context (set by middleware)
	userID := uuid.Nil
	if uid, exists := c.Get("user_id"); exists {
		if uidStr, ok := uid.(string); ok {
			userID, _ = uuid.Parse(uidStr)
		}
	}

	// Use default KMS key if not provided
	if req.KMSKeyID == "" {
		req.KMSKeyID = "arn:aws:kms:us-east-1:123456789012:key/mock-key-id"
	}

	tmk, err := h.tmkService.RotateTMK(c.Request.Context(), tenantID, userID, req.KMSKeyID)
	if err != nil {
		respondInternal(c, err, "failed to rotate TMK")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"message":     "TMK rotated successfully",
		"key_version": tmk.KeyVersion,
		"created_at":  tmk.CreatedAt,
		"reason":      req.Reason,
	})
}

// ExportTMK exports the encrypted TMK for backup
func (h *EncryptionAdminHandler) ExportTMK(c *gin.Context) {
	var req struct {
		TenantID string `json:"tenant_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	// Get user ID from JWT context
	// The key audit must name who exported it (auth stores a uuid.UUID)
	userID := uuid.Nil
	switch uid, _ := c.Get("user_id"); v := uid.(type) {
	case uuid.UUID:
		userID = v
	case string:
		userID, _ = uuid.Parse(v)
	}
	if userID == uuid.Nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}

	// The export is the KMS-wrapped key: useless without access to the KMS key
	exportedKey, err := h.tmkService.ExportTMKForBackup(c.Request.Context(), tenantID, userID)
	if err != nil {
		respondInternal(c, err, "failed to export TMK")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":      true,
		"exported_key": exportedKey,
		"tenant_id":    tenantID,
		"exported_at":  time.Now().Format(time.RFC3339),
	})
}

// ListRewrapJobs lists all DEK re-wrap jobs for a tenant
func (h *EncryptionAdminHandler) ListRewrapJobs(c *gin.Context) {
	tenantIDStr := c.Query("tenant_id")
	if tenantIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id query parameter is required"})
		return
	}

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	// Get status filter (optional)
	status := c.Query("status") // pending, in_progress, completed, failed, cancelled

	jobs, err := h.rewrapService.ListJobs(c.Request.Context(), tenantID, status)
	if err != nil {
		respondInternal(c, err, "failed to list rewrap jobs")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"jobs":  jobs,
		"count": len(jobs),
	})
}

// StartRewrap starts a DEK re-wrap job
func (h *EncryptionAdminHandler) StartRewrap(c *gin.Context) {
	var req struct {
		TenantID      string `json:"tenant_id" binding:"required"`
		OldTMKVersion int    `json:"old_tmk_version" binding:"required"`
		NewTMKVersion int    `json:"new_tmk_version" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	job, err := h.rewrapService.StartRewrapJob(
		c.Request.Context(),
		tenantID,
		req.OldTMKVersion,
		req.NewTMKVersion,
	)
	if err != nil {
		respondInternal(c, err, "failed to start re-wrap job")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Re-wrap job started successfully",
		"job_id":  job.JobID,
	})
}

// GetRewrapStatus returns the status of a re-wrap job
func (h *EncryptionAdminHandler) GetRewrapStatus(c *gin.Context) {
	jobIDStr := c.Param("job_id")

	jobID, err := uuid.Parse(jobIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job_id format"})
		return
	}

	status, err := h.rewrapService.GetJobStatus(jobID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "job not found: " + err.Error()})
		return
	}

	c.JSON(http.StatusOK, status)
}

// CancelRewrap cancels a running re-wrap job
func (h *EncryptionAdminHandler) CancelRewrap(c *gin.Context) {
	jobIDStr := c.Param("job_id")

	jobID, err := uuid.Parse(jobIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid job_id format"})
		return
	}

	err = h.rewrapService.CancelJob(jobID)
	if err != nil {
		respondInternal(c, err, "failed to cancel job")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "Re-wrap job cancelled",
		"job_id":  jobID,
	})
}

// ListBackups lists all encrypted backups for a tenant
func (h *EncryptionAdminHandler) ListBackups(c *gin.Context) {
	tenantIDStr := c.Query("tenant_id")
	if tenantIDStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant_id query parameter is required"})
		return
	}

	tenantID, err := uuid.Parse(tenantIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	// Get optional filters
	backupType := c.Query("type") // database, keys, all

	backups, err := h.encryptedBackupService.ListBackups(c.Request.Context(), tenantID, backupType)
	if err != nil {
		respondInternal(c, err, "failed to list backups")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"backups": backups,
		"count":   len(backups),
	})
}

// CreateBackup creates an encrypted database backup
func (h *EncryptionAdminHandler) CreateBackup(c *gin.Context) {
	var req struct {
		BackupType  string `json:"backup_type" binding:"required"` // "database" or "keys"
		CrossRegion bool   `json:"cross_region,omitempty"`
		VerifyAfter bool   `json:"verify_after,omitempty"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	if req.BackupType != "database" && req.BackupType != "keys" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "backup_type must be 'database' or 'keys'"})
		return
	}

	backupMetadata, err := h.encryptedBackupService.BackupDatabase(c.Request.Context())
	if errors.Is(err, service.ErrBackupsNotConfigured) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		respondInternal(c, err, "failed to create backup")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"message":     "Backup created successfully",
		"backup_id":   backupMetadata.BackupID,
		"backup_type": req.BackupType,
		"created_at":  backupMetadata.Timestamp.Format(time.RFC3339),
	})
}

// CreateKeyBackup creates an encrypted key backup
func (h *EncryptionAdminHandler) CreateKeyBackup(c *gin.Context) {
	var req struct {
		TenantID string `json:"tenant_id" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body: " + err.Error()})
		return
	}

	tenantID, err := uuid.Parse(req.TenantID)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id format"})
		return
	}

	backupMetadata, err := h.encryptedBackupService.BackupKeys(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "failed to create key backup")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":    true,
		"message":    "Key backup created successfully",
		"backup_id":  backupMetadata.BackupID,
		"tenant_id":  tenantID,
		"created_at": backupMetadata.Timestamp.Format(time.RFC3339),
	})
}

// verifyEngineBackup answers verify and test-restore for backups made by the
// backup engine: a full decrypt, checksum and archive read. It reports false
// for other backups (key backups), which keep the older checks.
func (h *EncryptionAdminHandler) verifyEngineBackup(c *gin.Context, backupID uuid.UUID) bool {
	e := h.encryptedBackupService.Engine()
	if e == nil {
		return false
	}
	if _, err := e.Get(backupID); err != nil {
		return false
	}
	rep, err := h.encryptedBackupService.VerifyDatabaseBackup(c.Request.Context(), backupID)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"backup_id": backupID, "overall_pass": false, "error": err.Error()})
		return true
	}
	c.JSON(http.StatusOK, gin.H{"backup_id": backupID, "overall_pass": true, "report": rep,
		"verified_at": rep.VerifiedAt.Format(time.RFC3339)})
	return true
}

// VerifyBackup verifies the integrity of a backup
func (h *EncryptionAdminHandler) VerifyBackup(c *gin.Context) {
	backupIDStr := c.Param("backup_id")

	backupID, err := uuid.Parse(backupIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid backup_id format"})
		return
	}
	if h.verifyEngineBackup(c, backupID) {
		return
	}

	// Perform comprehensive backup verification
	startTime := time.Now()
	verificationResult := gin.H{
		"backup_id":    backupID,
		"verified_at":  startTime.Format(time.RFC3339),
		"overall_pass": true,
		"checks":       []gin.H{},
	}

	checks := []gin.H{}
	allPassed := true

	// Check 1: Verify backup exists and can be accessed
	backupExists := true
	backupExistsErr := h.encryptedBackupService.VerifyBackupExists(c.Request.Context(), backupID)
	if backupExistsErr != nil {
		backupExists = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "backup_exists",
		"status":  getCheckStatus(backupExists),
		"message": getCheckMessage(backupExists, "Backup file exists and is accessible", "Backup file not found or inaccessible"),
		"error":   getErrorMessage(backupExistsErr),
	})

	// Check 2: Validate backup metadata
	metadataValid := true
	metadataErr := h.encryptedBackupService.VerifyBackupMetadata(c.Request.Context(), backupID)
	if metadataErr != nil {
		metadataValid = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "metadata_valid",
		"status":  getCheckStatus(metadataValid),
		"message": getCheckMessage(metadataValid, "Backup metadata is valid and complete", "Backup metadata is corrupted or incomplete"),
		"error":   getErrorMessage(metadataErr),
	})

	// Check 3: Verify checksum/integrity
	checksumValid := true
	checksumErr := h.encryptedBackupService.VerifyBackupChecksum(c.Request.Context(), backupID)
	if checksumErr != nil {
		checksumValid = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "checksum_integrity",
		"status":  getCheckStatus(checksumValid),
		"message": getCheckMessage(checksumValid, "SHA-256 checksum verification passed", "Checksum mismatch - backup may be corrupted"),
		"error":   getErrorMessage(checksumErr),
	})

	// Check 4: Verify KEK (Key Encryption Key) availability
	kekAvailable := true
	kekErr := h.encryptedBackupService.VerifyKEKAvailability(c.Request.Context(), backupID)
	if kekErr != nil {
		kekAvailable = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "kek_available",
		"status":  getCheckStatus(kekAvailable),
		"message": getCheckMessage(kekAvailable, "Key encryption key is available for decryption", "KEK not available - cannot decrypt backup"),
		"error":   getErrorMessage(kekErr),
	})

	// Check 5: Test encryption/decryption with sample data
	encryptionTestPassed := true
	encTestErr := h.encryptedBackupService.TestBackupEncryption(c.Request.Context(), backupID)
	if encTestErr != nil {
		encryptionTestPassed = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "encryption_test",
		"status":  getCheckStatus(encryptionTestPassed),
		"message": getCheckMessage(encryptionTestPassed, "Sample data decryption successful", "Failed to decrypt sample data from backup"),
		"error":   getErrorMessage(encTestErr),
	})

	// Check 6: Verify backup completeness (all required components present)
	completenessCheck := true
	compErr := h.encryptedBackupService.VerifyBackupCompleteness(c.Request.Context(), backupID)
	if compErr != nil {
		completenessCheck = false
		allPassed = false
	}
	checks = append(checks, gin.H{
		"check":   "backup_completeness",
		"status":  getCheckStatus(completenessCheck),
		"message": getCheckMessage(completenessCheck, "All backup components present", "Backup is incomplete - missing components"),
		"error":   getErrorMessage(compErr),
	})

	// Calculate verification duration
	verificationDuration := time.Since(startTime)

	// Build final result
	verificationResult["overall_pass"] = allPassed
	verificationResult["checks"] = checks
	verificationResult["total_checks"] = len(checks)
	verificationResult["passed_checks"] = countPassedChecks(checks)
	verificationResult["failed_checks"] = len(checks) - countPassedChecks(checks)
	verificationResult["verification_duration_ms"] = verificationDuration.Milliseconds()
	verificationResult["can_restore"] = allPassed

	if allPassed {
		verificationResult["message"] = "Backup verification passed all checks - backup is valid and restorable"
		c.JSON(http.StatusOK, verificationResult)
	} else {
		verificationResult["message"] = "Backup verification failed - backup may not be restorable"
		c.JSON(http.StatusOK, verificationResult) // Still 200, but with failed status
	}
}

// RestoreBackup restores from an encrypted backup
func (h *EncryptionAdminHandler) RestoreBackup(c *gin.Context) {
	backupIDStr := c.Param("backup_id")

	backupID, err := uuid.Parse(backupIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid backup_id format"})
		return
	}

	err = h.encryptedBackupService.RestoreDatabase(c.Request.Context(), backupID)
	if errors.Is(err, service.ErrRestoreOffline) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error(), "restore": "offline"})
		return
	}
	if err != nil {
		respondInternal(c, err, "failed to restore backup")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success":     true,
		"message":     "Backup restored successfully",
		"backup_id":   backupID,
		"restored_at": time.Now().Format(time.RFC3339),
	})
}

// TestRestore performs a dry-run restore test
func (h *EncryptionAdminHandler) TestRestore(c *gin.Context) {
	backupIDStr := c.Param("backup_id")

	backupID, err := uuid.Parse(backupIDStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid backup_id format"})
		return
	}
	if h.verifyEngineBackup(c, backupID) {
		return
	}

	// Perform comprehensive dry-run restore test
	startTime := time.Now()
	testResult := gin.H{
		"backup_id":    backupID,
		"test_type":    "dry_run_restore",
		"started_at":   startTime.Format(time.RFC3339),
		"overall_pass": true,
		"test_phases":  []gin.H{},
	}

	phases := []gin.H{}
	allPassed := true

	// Phase 1: Pre-flight checks
	preflightPassed := true
	preflightErr := h.encryptedBackupService.TestRestorePreflight(c.Request.Context(), backupID)
	if preflightErr != nil {
		preflightPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "preflight_checks",
		"status":   getCheckStatus(preflightPassed),
		"message":  getCheckMessage(preflightPassed, "Pre-flight checks passed", "Pre-flight checks failed"),
		"details":  "Verified backup exists, metadata valid, and system ready",
		"error":    getErrorMessage(preflightErr),
		"duration": time.Since(startTime).Milliseconds(),
	})

	// Phase 2: KEK retrieval and validation
	phase2Start := time.Now()
	kekRetrievalPassed := true
	kekErr := h.encryptedBackupService.TestRestoreKEKRetrieval(c.Request.Context(), backupID)
	if kekErr != nil {
		kekRetrievalPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "kek_retrieval",
		"status":   getCheckStatus(kekRetrievalPassed),
		"message":  getCheckMessage(kekRetrievalPassed, "KEK successfully retrieved from KMS", "Failed to retrieve KEK from KMS"),
		"details":  "Validated KMS connectivity and key availability",
		"error":    getErrorMessage(kekErr),
		"duration": time.Since(phase2Start).Milliseconds(),
	})

	// Phase 3: Decrypt backup header and metadata
	phase3Start := time.Now()
	headerDecryptPassed := true
	headerErr := h.encryptedBackupService.TestRestoreDecryptHeader(c.Request.Context(), backupID)
	if headerErr != nil {
		headerDecryptPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "decrypt_header",
		"status":   getCheckStatus(headerDecryptPassed),
		"message":  getCheckMessage(headerDecryptPassed, "Backup header decrypted successfully", "Failed to decrypt backup header"),
		"details":  "Validated encryption keys and backup structure",
		"error":    getErrorMessage(headerErr),
		"duration": time.Since(phase3Start).Milliseconds(),
	})

	// Phase 4: Sample data decryption test (10% of backup)
	phase4Start := time.Now()
	sampleDecryptPassed := true
	sampleErr := h.encryptedBackupService.TestRestoreSampleDecryption(c.Request.Context(), backupID)
	if sampleErr != nil {
		sampleDecryptPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "sample_decryption",
		"status":   getCheckStatus(sampleDecryptPassed),
		"message":  getCheckMessage(sampleDecryptPassed, "Sample data decryption successful", "Failed to decrypt sample data"),
		"details":  "Tested decryption on 10% sample of backup data",
		"error":    getErrorMessage(sampleErr),
		"duration": time.Since(phase4Start).Milliseconds(),
	})

	// Phase 5: Restore simulation (no actual data written)
	phase5Start := time.Now()
	simulationPassed := true
	simErr := h.encryptedBackupService.TestRestoreSimulation(c.Request.Context(), backupID)
	if simErr != nil {
		simulationPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "restore_simulation",
		"status":   getCheckStatus(simulationPassed),
		"message":  getCheckMessage(simulationPassed, "Restore simulation completed successfully", "Restore simulation failed"),
		"details":  "Simulated full restore process without writing data",
		"error":    getErrorMessage(simErr),
		"duration": time.Since(phase5Start).Milliseconds(),
	})

	// Phase 6: Database schema validation
	phase6Start := time.Now()
	schemaValidPassed := true
	schemaErr := h.encryptedBackupService.TestRestoreSchemaValidation(c.Request.Context(), backupID)
	if schemaErr != nil {
		schemaValidPassed = false
		allPassed = false
	}
	phases = append(phases, gin.H{
		"phase":    "schema_validation",
		"status":   getCheckStatus(schemaValidPassed),
		"message":  getCheckMessage(schemaValidPassed, "Database schema matches current version", "Schema version mismatch detected"),
		"details":  "Validated backup schema compatibility with current database",
		"error":    getErrorMessage(schemaErr),
		"duration": time.Since(phase6Start).Milliseconds(),
	})

	// Calculate total test duration
	totalDuration := time.Since(startTime)

	// Calculate estimated restore time based on sample decryption
	estimatedRestoreTime := calculateEstimatedRestoreTime(totalDuration, sampleDecryptPassed)

	// Build final result
	testResult["overall_pass"] = allPassed
	testResult["test_phases"] = phases
	testResult["total_phases"] = len(phases)
	testResult["passed_phases"] = countPassedChecks(phases)
	testResult["failed_phases"] = len(phases) - countPassedChecks(phases)
	testResult["total_duration_ms"] = totalDuration.Milliseconds()
	testResult["estimated_restore_time"] = estimatedRestoreTime
	testResult["can_restore"] = allPassed
	testResult["backup_valid"] = allPassed
	testResult["kek_available"] = kekRetrievalPassed
	testResult["completed_at"] = time.Now().Format(time.RFC3339)

	if allPassed {
		testResult["recommendation"] = "Backup is valid and can be safely restored"
		testResult["risk_level"] = "low"
		c.JSON(http.StatusOK, testResult)
	} else {
		testResult["recommendation"] = "Backup restore may fail - resolve issues before attempting restore"
		testResult["risk_level"] = "high"
		c.JSON(http.StatusOK, testResult) // Still 200, but with failed status
	}
}

// Helper functions for backup verification

func getCheckStatus(passed bool) string {
	if passed {
		return "passed"
	}
	return "failed"
}

func getCheckMessage(passed bool, successMsg, failMsg string) string {
	if passed {
		return successMsg
	}
	return failMsg
}

func getErrorMessage(err error) interface{} {
	if err != nil {
		return err.Error()
	}
	return nil
}

func countPassedChecks(checks []gin.H) int {
	passed := 0
	for _, check := range checks {
		if status, ok := check["status"].(string); ok && status == "passed" {
			passed++
		}
	}
	return passed
}

func calculateEstimatedRestoreTime(testDuration time.Duration, samplePassed bool) string {
	if !samplePassed {
		return "unknown (sample decryption failed)"
	}
	// Estimate: sample was 10%, so full restore is ~10x the sample time
	// Add overhead factor of 1.2 for safety
	estimated := time.Duration(float64(testDuration) * 10.0 * 1.2)
	if estimated < time.Minute {
		return "< 1 minute"
	} else if estimated < time.Hour {
		return fmt.Sprintf("~%d minutes", int(estimated.Minutes()))
	}
	return fmt.Sprintf("~%.1f hours", estimated.Hours())
}
