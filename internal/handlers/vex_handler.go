package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/productvex"
	"github.com/securestor/securestor/internal/vex"
)

// VEXHandler serves vulnerability exchange documents:
//
//	GET /artifacts/:id/vex                              OpenVEX for one artifact
//	GET /products/:id/releases/:releaseId/vex           OpenVEX for a release's artifacts
//	GET /products/:id/vulnerabilities                   each vulnerability's status per release
type VEXHandler struct {
	ev          *productvex.Loader
	products    *products.Store
	getArtifact func(id, tenantID uuid.UUID) (*models.Artifact, error)
}

// NewVEXHandler creates the handler.
func NewVEXHandler(loader *productvex.Loader, productStore *products.Store,
	getArtifact func(id, tenantID uuid.UUID) (*models.Artifact, error)) *VEXHandler {
	return &VEXHandler{ev: loader, products: productStore, getArtifact: getArtifact}
}

// RegisterRoutes registers the routes.
func (h *VEXHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/artifacts/:id/vex", h.ArtifactVEX)
	rg.GET("/products/:id/releases/:releaseId/vex", h.ReleaseVEX)
	rg.GET("/products/:id/vulnerabilities", h.ProductVulnerabilities)
}

func (h *VEXHandler) ArtifactVEX(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "Artifact not found")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	a, err := h.getArtifact(id, tenantID)
	if err != nil || a == nil || a.TenantID != tenantID {
		c.JSON(http.StatusNotFound, gin.H{"error": "Artifact not found"})
		return
	}
	scanned, _, _, assessed, err := h.ev.Assess(ctx, tenantID, []uuid.UUID{a.ID})
	if err != nil {
		h.fail(c, err)
		return
	}
	art := productvex.Artifact(products.ReleaseArtifact{ID: a.ID, Name: a.Name, Version: a.Version, Type: a.Type,
		Checksum: a.Checksum, RepositoryID: a.RepositoryID}, nil, scanned)
	if art.ScannedAt == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "The artifact has no completed security scan, so there is nothing to state yet"})
		return
	}
	doc := vex.BuildOpenVEX(h.ev.TenantName(ctx, tenantID), []vex.Artifact{art}, assessed, h.ev.Now())
	h.attach(c, fmt.Sprintf("%s-%s.openvex.json", a.Name, a.Version), doc)
}

func (h *VEXHandler) ReleaseVEX(c *gin.Context) {
	tenantID, productID, ok := h.productIDs(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	r, err := h.products.GetRelease(ctx, tenantID, productID, releaseID)
	if err != nil {
		h.fail(c, err)
		return
	}
	ids := make([]uuid.UUID, 0, len(r.Artifacts))
	for _, a := range r.Artifacts {
		ids = append(ids, a.ID)
	}
	scanned, _, _, assessed, err := h.ev.Assess(ctx, tenantID, ids)
	if err != nil {
		h.fail(c, err)
		return
	}
	arts := make([]vex.Artifact, 0, len(r.Artifacts))
	for _, a := range r.Artifacts {
		arts = append(arts, productvex.Artifact(a, r.ReleasedAt, scanned))
	}
	p, err := h.products.GetProduct(ctx, tenantID, productID)
	if err != nil {
		h.fail(c, err)
		return
	}
	author := p.Manufacturer
	if author == "" {
		author = h.ev.TenantName(ctx, tenantID)
	}
	doc := vex.BuildOpenVEX(author, arts, assessed, h.ev.Now())
	h.attach(c, fmt.Sprintf("%s-%s.openvex.json", p.Name, r.Version), doc)
}

func (h *VEXHandler) ProductVulnerabilities(c *gin.Context) {
	tenantID, productID, ok := h.productIDs(c)
	if !ok {
		return
	}
	d, err := h.ev.Product(c.Request.Context(), tenantID, productID, productvex.BaseURL(c))
	if err != nil {
		h.fail(c, err)
		return
	}
	vulns := vex.ProductVulnerabilities(d.VEX, d.Assessed)
	c.JSON(http.StatusOK, gin.H{"vulnerabilities": vulns, "total": len(vulns)})
}

func (h *VEXHandler) productIDs(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return uuid.Nil, uuid.Nil, false
	}
	id, ok := pathID(c, "id", "Product not found")
	return tenantID, id, ok
}

// attach answers with JSON; ?download=true makes it a file download.
func (h *VEXHandler) attach(c *gin.Context, filename string, doc interface{}) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		h.fail(c, err)
		return
	}
	if c.Query("download") == "true" {
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", productvex.Filename(filename)))
	}
	c.Data(http.StatusOK, "application/json; charset=utf-8", b)
}

func (h *VEXHandler) fail(c *gin.Context, err error) {
	if errors.Is(err, products.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
		return
	}
	slog.ErrorContext(c.Request.Context(), "vex request failed", "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to build the document"})
}
