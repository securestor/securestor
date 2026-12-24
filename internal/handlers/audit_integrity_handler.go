package handlers

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/auditchain"
)

// AuditIntegrityHandler exposes verification of the tamper-evident audit log.
type AuditIntegrityHandler struct {
	svc *auditchain.Service
}

// NewAuditIntegrityHandler creates the handler.
func NewAuditIntegrityHandler(svc *auditchain.Service) *AuditIntegrityHandler {
	return &AuditIntegrityHandler{svc: svc}
}

// RegisterRoutes adds the /audit/integrity routes.
func (h *AuditIntegrityHandler) RegisterRoutes(rg *gin.RouterGroup) {
	g := rg.Group("/audit/integrity")
	g.GET("", h.Verify)
	g.POST("/checkpoint", h.Checkpoint)
	g.GET("/public-key", h.PublicKey)
}

// integrityTenant resolves the tenant to act on: the caller's own, or for a
// super admin any tenant named by ?tenant_id=. Only admins may proceed.
func integrityTenant(c *gin.Context) (uuid.UUID, bool) {
	if !isAdminRequestGin(c) {
		if super, _ := c.Get("is_super_admin"); super != true {
			c.JSON(http.StatusForbidden, gin.H{"error": "admin access required"})
			return uuid.Nil, false
		}
	}
	var tenant uuid.UUID
	if q := c.Query("tenant_id"); q != "" {
		id, err := uuid.Parse(q)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid tenant_id"})
			return uuid.Nil, false
		}
		tenant = id
	} else if v, ok := c.Get("tenant_id"); ok {
		tenant, _ = v.(uuid.UUID)
	}
	if tenant == uuid.Nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no tenant context"})
		return uuid.Nil, false
	}
	if !callerMayAccessTenant(c, tenant) {
		c.JSON(http.StatusForbidden, gin.H{"error": "access to this tenant is not allowed"})
		return uuid.Nil, false
	}
	return tenant, true
}

// Verify handles GET /audit/integrity: recomputes the tenant's audit chain
// and checks its signed checkpoints. 200 with intact=false when tampering is
// found; the response describes where.
func (h *AuditIntegrityHandler) Verify(c *gin.Context) {
	tenant, ok := integrityTenant(c)
	if !ok {
		return
	}
	rep, err := h.svc.Verify(c.Request.Context(), tenant)
	if err != nil {
		respondInternal(c, err, "audit log verification failed")
		return
	}
	c.JSON(http.StatusOK, rep)
}

// Checkpoint handles POST /audit/integrity/checkpoint: signs the current
// chain head now instead of waiting for the scheduled checkpoint.
func (h *AuditIntegrityHandler) Checkpoint(c *gin.Context) {
	tenant, ok := integrityTenant(c)
	if !ok {
		return
	}
	cp, err := h.svc.Checkpoint(c.Request.Context(), tenant)
	if errors.Is(err, auditchain.ErrChainBroken) {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		respondInternal(c, err, "checkpoint failed")
		return
	}
	if cp == nil {
		c.JSON(http.StatusOK, gin.H{"checkpointed": false, "message": "no new audit entries since the last checkpoint"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"checkpointed": true, "checkpoint": cp})
}

// PublicKey handles GET /audit/integrity/public-key: the key that verifies
// checkpoints. Keep a copy outside SecureStor.
func (h *AuditIntegrityHandler) PublicKey(c *gin.Context) {
	s := h.svc.Signer()
	c.JSON(http.StatusOK, gin.H{
		"algorithm":      "Ed25519",
		"key_id":         s.KeyID(),
		"public_key":     base64.StdEncoding.EncodeToString(s.PublicKey()),
		"message_format": "securestor-audit-checkpoint-v1\\ntenant:<uuid>\\nseq:<n>\\nhash:<hex>\\ntime:<RFC3339Nano UTC>\\n",
	})
}
