package handlers

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/ciauth"
)

// CITrustHandler manages CI trust policies (tenant admins) and exchanges CI
// identity tokens for SecureStor tokens (public):
//
//	GET    /ci/trust-policies              list
//	POST   /ci/trust-policies              create (and its service account)
//	GET    /ci/trust-policies/:policy_id   one
//	PUT    /ci/trust-policies/:policy_id   replace settings
//	DELETE /ci/trust-policies/:policy_id   delete (the service account is deactivated)
//	POST   /ci/token                       {"tenant": slug or ID, "token": CI OIDC token} (no session)
type CITrustHandler struct {
	store     *ciauth.Store
	exchanger *ciauth.Exchanger
	// tenantOf resolves an active tenant from its slug or ID.
	tenantOf func(ctx context.Context, slugOrID string) (uuid.UUID, error)
}

// NewCITrustHandler creates the handler.
func NewCITrustHandler(store *ciauth.Store, ex *ciauth.Exchanger) *CITrustHandler {
	return &CITrustHandler{store: store, exchanger: ex, tenantOf: store.ActiveTenant}
}

// RegisterRoutes registers the admin routes (under /api/v1, authenticated).
func (h *CITrustHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/ci/trust-policies", h.list)
	rg.POST("/ci/trust-policies", h.create)
	rg.GET("/ci/trust-policies/:policy_id", h.get)
	rg.PUT("/ci/trust-policies/:policy_id", h.update)
	rg.DELETE("/ci/trust-policies/:policy_id", h.remove)
}

// RegisterPublicRoutes registers the token exchange (no session).
func (h *CITrustHandler) RegisterPublicRoutes(rg *gin.RouterGroup) {
	rg.POST("/ci/token", h.exchange)
}

func (h *CITrustHandler) list(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	list, err := h.store.List(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"policies": list})
}

func (h *CITrustHandler) create(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	in, ok := bindPolicy(c)
	if !ok {
		return
	}
	v, _ := c.Get("user_id")
	actor, _ := v.(uuid.UUID)
	p, err := h.store.Create(c.Request.Context(), tenantID, actor, in)
	if err != nil {
		respondCIError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"policy": p})
}

func (h *CITrustHandler) get(c *gin.Context) {
	tenantID, id, ok := policyTarget(c)
	if !ok {
		return
	}
	p, err := h.store.Get(c.Request.Context(), tenantID, id)
	if err != nil {
		respondCIError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": p})
}

func (h *CITrustHandler) update(c *gin.Context) {
	tenantID, id, ok := policyTarget(c)
	if !ok {
		return
	}
	in, ok := bindPolicy(c)
	if !ok {
		return
	}
	p, err := h.store.Update(c.Request.Context(), tenantID, id, in)
	if err != nil {
		respondCIError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": p})
}

func (h *CITrustHandler) remove(c *gin.Context) {
	tenantID, id, ok := policyTarget(c)
	if !ok {
		return
	}
	if err := h.store.Delete(c.Request.Context(), tenantID, id); err != nil {
		respondCIError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *CITrustHandler) exchange(c *gin.Context) {
	var body struct {
		Tenant string `json:"tenant"`
		Token  string `json:"token"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, ciauth.MaxTokenBytes+1024)
	if err := c.ShouldBindJSON(&body); err != nil || strings.TrimSpace(body.Tenant) == "" || strings.TrimSpace(body.Token) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "tenant and token are required"})
		return
	}
	tenantID, err := h.tenantOf(c.Request.Context(), strings.TrimSpace(body.Tenant))
	if err != nil {
		// Same answer as a rejected token: do not reveal which tenants exist.
		c.JSON(http.StatusUnauthorized, gin.H{"error": ciauth.ErrRejected.Error()})
		return
	}
	res, err := h.exchanger.Exchange(c.Request.Context(), tenantID, body.Token)
	switch {
	case errors.Is(err, ciauth.ErrRejected), errors.Is(err, ciauth.ErrReplayed):
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
	case err != nil:
		respondInternal(c, err, "")
	default:
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, res)
	}
}

func bindPolicy(c *gin.Context) (ciauth.PolicyInput, bool) {
	var in ciauth.PolicyInput
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 32<<10)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON body"})
		return in, false
	}
	return in, true
}

func policyTarget(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, uuid.Nil, false
	}
	id, err := uuid.Parse(c.Param("policy_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid policy ID"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, id, true
}

func respondCIError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ciauth.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, ciauth.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": ciauth.ErrNotFound.Error()})
	case errors.Is(err, ciauth.ErrConflict):
		c.JSON(http.StatusConflict, gin.H{"error": ciauth.ErrConflict.Error()})
	default:
		respondInternal(c, err, "")
	}
}
