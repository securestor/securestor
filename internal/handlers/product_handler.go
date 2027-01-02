package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/products"
	"github.com/securestor/securestor/internal/service"
)

// ProductHandler serves CRA products and releases:
//
//	GET    /products                          list
//	POST   /products                          create
//	GET    /products/:id                      product with its releases
//	PUT    /products/:id                      update
//	DELETE /products/:id                      delete with its releases
//	GET    /products/:id/user-information     what its users have to be told (CRA Annex II), and what is missing
//	PUT    /products/:id/user-information     replace it
//	PUT    /products/:id/projects             {add?, remove?}  the projects whose builds become its releases
//	POST   /products/:id/releases             add a release (artifact_ids optional)
//	GET    /products/:id/releases/:releaseId  release with its artifacts and their policy status
//	PUT    /products/:id/releases/:releaseId  update (artifact_ids, when present, replaces the list)
//	DELETE /products/:id/releases/:releaseId  delete
//	PUT    /products/:id/releases/:releaseId/protection  {lifted, reason}  let its artifacts be deleted, or not
//	GET    /products/:id/releases/:releaseId/user-information  the page for its users: format=json|html, lang=en|da, download=true
//	GET    /artifacts/:id/releases            the releases an artifact belongs to
type ProductHandler struct {
	store    *products.Store
	evaluate func(ctx context.Context, tenantID, artifactID uuid.UUID) (*CheckResponse, error)
	audit    *service.AuditLogService
}

// NewProductHandler creates the handler. evaluate and audit may be nil.
func NewProductHandler(store *products.Store, evaluate func(ctx context.Context, tenantID, artifactID uuid.UUID) (*CheckResponse, error), audit *service.AuditLogService) *ProductHandler {
	return &ProductHandler{store: store, evaluate: evaluate, audit: audit}
}

// RegisterRoutes registers the routes.
func (h *ProductHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/products", h.List)
	rg.POST("/products", h.Create)
	rg.GET("/products/:id", h.Get)
	rg.PUT("/products/:id", h.Update)
	rg.DELETE("/products/:id", h.Delete)
	rg.GET("/products/:id/user-information", h.UserInformation)
	rg.PUT("/products/:id/user-information", h.SetUserInformation)
	rg.PUT("/products/:id/projects", h.SetProjects)
	rg.POST("/products/:id/releases", h.CreateRelease)
	rg.GET("/products/:id/releases/:releaseId", h.GetRelease)
	rg.PUT("/products/:id/releases/:releaseId", h.UpdateRelease)
	rg.DELETE("/products/:id/releases/:releaseId", h.DeleteRelease)
	rg.PUT("/products/:id/releases/:releaseId/protection", h.SetReleaseProtection)
	rg.GET("/products/:id/releases/:releaseId/user-information", h.UserPage)
	rg.GET("/artifacts/:id/releases", h.ArtifactReleases)
}

func (h *ProductHandler) List(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	list, err := h.store.ListProducts(c.Request.Context(), tenantID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"products": list, "total": len(list)})
}

func (h *ProductHandler) Create(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	var in products.ProductInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	p, err := h.store.CreateProduct(c.Request.Context(), tenantID, in, callerActor(c).Name)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, p)
}

func (h *ProductHandler) Get(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	p, err := h.store.GetProduct(ctx, tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	releases, err := h.store.ListReleases(ctx, tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	projects, err := h.store.Projects(ctx, tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"product": p, "releases": releases, "projects": projects})
}

// UserInformation returns what the users of a product have to be told.
func (h *ProductHandler) UserInformation(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	in, err := h.store.UserInformation(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	h.respondUserInformation(c, tenantID, id, in)
}

// SetUserInformation replaces it.
func (h *ProductHandler) SetUserInformation(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	var in products.UserInformation
	if !bindBody(c, &in) {
		return
	}
	saved, err := h.store.SetUserInformation(c.Request.Context(), tenantID, id, in)
	if err != nil {
		h.writeError(c, err)
		return
	}
	h.respondUserInformation(c, tenantID, id, saved)
}

func (h *ProductHandler) respondUserInformation(c *gin.Context, tenantID, id uuid.UUID, in *products.UserInformation) {
	p, err := h.store.GetProduct(c.Request.Context(), tenantID, id)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user_information": in, "points": products.InformationPoints(p, *in)})
}

// UserPage returns what the users of a release are told, as data or as a page.
func (h *ProductHandler) UserPage(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	format, lang := c.DefaultQuery("format", "json"), c.DefaultQuery("lang", "en")
	if format != "json" && format != "html" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "format must be json or html"})
		return
	}
	if !products.PageLanguage(lang) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "lang must be en or da"})
		return
	}
	page, err := h.store.UserPage(c.Request.Context(), tenantID, id, releaseID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	if c.Query("download") == "true" {
		name := fileName(page.Product, page.Version, "user-information") + "." + format
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	}
	if format == "json" {
		c.JSON(http.StatusOK, page)
		return
	}
	html, err := page.HTML(lang)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.Header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox")
	c.Data(http.StatusOK, "text/html; charset=utf-8", html)
}

// SetProjects says which projects a product is made from.
func (h *ProductHandler) SetProjects(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	var in struct {
		Add    []string `json:"add"`
		Remove []string `json:"remove"`
	}
	if !bindBody(c, &in) {
		return
	}
	projects, err := h.store.SetProjects(c.Request.Context(), tenantID, id, in.Add, in.Remove)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"projects": projects})
}

func (h *ProductHandler) Update(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	var in products.ProductInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	p, err := h.store.UpdateProduct(c.Request.Context(), tenantID, id, in)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, p)
}

func (h *ProductHandler) Delete(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	if err := h.store.DeleteProduct(c.Request.Context(), tenantID, id); err != nil {
		h.writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *ProductHandler) CreateRelease(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	var in products.ReleaseInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	r, err := h.store.CreateRelease(c.Request.Context(), tenantID, id, in, callerActor(c).Name)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusCreated, r)
}

// ReleaseArtifactStatus is an artifact of a release with its policy decision.
type ReleaseArtifactStatus struct {
	products.ReleaseArtifact
	Decision string              `json:"decision,omitempty"`
	Counts   downloadgate.Counts `json:"counts"`
	Waived   downloadgate.Counts `json:"waived"`
}

func (h *ProductHandler) GetRelease(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	ctx := c.Request.Context()
	r, err := h.store.GetRelease(ctx, tenantID, id, releaseID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	arts := make([]ReleaseArtifactStatus, 0, len(r.Artifacts))
	var decisions []string
	for _, a := range r.Artifacts {
		st := ReleaseArtifactStatus{ReleaseArtifact: a}
		if h.evaluate != nil {
			if res, err := h.evaluate(ctx, tenantID, a.ID); err == nil {
				st.Decision, st.Counts, st.Waived = res.Decision, res.Counts, res.Waived
				decisions = append(decisions, res.Decision)
			} else {
				slog.WarnContext(ctx, "release artifact policy check failed", "release_id", r.ID, "artifact_id", a.ID, "error", err)
			}
		}
		arts = append(arts, st)
	}
	made, err := h.store.ReleaseBuilds(ctx, tenantID, releaseID)
	if err != nil {
		h.writeError(c, err)
		return
	}
	r.Artifacts = nil
	c.JSON(http.StatusOK, gin.H{"release": r, "artifacts": arts, "decision": worstDecision(decisions), "builds": made})
}

// worstDecision combines artifact decisions: fail beats pending beats warn beats pass.
func worstDecision(ds []string) string {
	if len(ds) == 0 {
		return ""
	}
	rank := map[string]int{pipelinegate.DecisionPass: 0, pipelinegate.DecisionWarn: 1, pipelinegate.DecisionPending: 2, pipelinegate.DecisionFail: 3}
	worst := pipelinegate.DecisionPass
	for _, d := range ds {
		if rank[d] > rank[worst] {
			worst = d
		}
	}
	return worst
}

func (h *ProductHandler) UpdateRelease(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	var in products.ReleaseInput
	var present map[string]json.RawMessage
	if json.Unmarshal(body, &in) != nil || json.Unmarshal(body, &present) != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	_, setArtifacts := present["artifact_ids"]
	r, err := h.store.UpdateRelease(c.Request.Context(), tenantID, id, releaseID, in, setArtifacts)
	if err != nil {
		h.writeError(c, err)
		return
	}
	c.JSON(http.StatusOK, r)
}

func (h *ProductHandler) DeleteRelease(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	if err := h.store.DeleteRelease(c.Request.Context(), tenantID, id, releaseID); err != nil {
		h.writeError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// SetReleaseProtection lifts or restores the protection of a release (administrators).
func (h *ProductHandler) SetReleaseProtection(c *gin.Context) {
	tenantID, id, ok := h.ids(c)
	if !ok {
		return
	}
	releaseID, ok := pathID(c, "releaseId", "Release not found")
	if !ok {
		return
	}
	var in struct {
		Lifted *bool  `json:"lifted"`
		Reason string `json:"reason"`
	}
	if !bindBody(c, &in) {
		return
	}
	if in.Lifted == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "lifted is required"})
		return
	}
	actor := callerActor(c)
	r, err := h.store.SetProtection(c.Request.Context(), tenantID, id, releaseID, *in.Lifted, in.Reason, actor.Name)
	if err != nil {
		h.writeError(c, err)
		return
	}
	event := service.ComplianceEvent{
		TenantID: tenantID, ActorID: actor.UserID, Area: "retention", Action: "retention.release_protection_restored",
		ResourceType: "product_release", ResourceID: releaseID.String(),
		Summary:   "Protection of release " + r.ProductName + " " + r.Version + " restored.",
		IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	}
	if *in.Lifted {
		event.Action = "retention.release_protection_lifted"
		event.Summary = "Protection of release " + r.ProductName + " " + r.Version + " lifted: its artifacts can be deleted."
		event.Details = map[string]interface{}{"reason": r.ProtectionLiftReason, "artifacts": r.ArtifactCount}
	}
	_ = h.audit.RecordCompliance(c.Request.Context(), event)
	c.JSON(http.StatusOK, r)
}

func (h *ProductHandler) ArtifactReleases(c *gin.Context) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "id", "Artifact not found")
	if !ok {
		return
	}
	m, err := h.store.ReleasesForArtifacts(c.Request.Context(), tenantID, []uuid.UUID{id})
	if err != nil {
		h.writeError(c, err)
		return
	}
	refs := m[id]
	if refs == nil {
		refs = []products.ReleaseRef{}
	}
	c.JSON(http.StatusOK, gin.H{"releases": refs})
}

func (h *ProductHandler) ids(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, ok := scanCallerTenant(c)
	if !ok {
		return uuid.Nil, uuid.Nil, false
	}
	id, ok := pathID(c, "id", "Product not found")
	return tenantID, id, ok
}

func pathID(c *gin.Context, name, notFound string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": notFound})
		return uuid.Nil, false
	}
	return id, true
}

func (h *ProductHandler) writeError(c *gin.Context, err error) {
	if RespondReleased(c, err) {
		return
	}
	switch {
	case errors.Is(err, products.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, products.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Not found"})
	case errors.Is(err, products.ErrDuplicate):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		slog.ErrorContext(c.Request.Context(), "product request failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to process the request"})
	}
}
