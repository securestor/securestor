package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/ciauth"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/pipelinegate"
	"github.com/securestor/securestor/internal/repoaccess"
)

// BuildsHandler records CI builds and their status:
//
//	POST  /builds                      start a build (idempotent for the same reporter)
//	GET   /builds                      list (?name=&status=&verified=&limit=&offset=)
//	GET   /builds/names                build names, for filters
//	GET   /builds/:build_id            one build with its artifacts
//	PATCH /builds/:build_id            finish it: passed, failed or cancelled
//	POST  /builds/:build_id/artifacts  link uploaded artifacts while it runs
//	GET   /artifacts/:id/builds        the builds that produced an artifact
//
// Requests made with a CI token (POST /ci/token) record verified builds.
type BuildsHandler struct {
	builds   *builds.Store
	ci       *ciauth.Store
	access   *repoaccess.Store
	bodySize int64
}

// NewBuildsHandler creates the handler.
func NewBuildsHandler(b *builds.Store, ci *ciauth.Store, access *repoaccess.Store) *BuildsHandler {
	return &BuildsHandler{builds: b, ci: ci, access: access, bodySize: 64 << 10}
}

// RegisterRoutes registers the routes.
func (h *BuildsHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.POST("/builds", h.start)
	rg.GET("/builds", h.list)
	rg.GET("/builds/names", h.names)
	rg.GET("/builds/:build_id", h.get)
	rg.PATCH("/builds/:build_id", h.finish)
	rg.POST("/builds/:build_id/artifacts", h.link)
	rg.GET("/artifacts/:id/builds", h.forArtifact)
}

// actor reads who is reporting, with the CI run when the request carries a CI token.
func (h *BuildsHandler) actor(c *gin.Context, tenantID uuid.UUID) (builds.Actor, error) {
	v, _ := c.Get("user_id")
	uid, _ := v.(uuid.UUID)
	a := builds.Actor{UserID: uid, Admin: middleware.CallerIsAdmin(c)}
	if id, ok := middleware.CIIdentityFrom(c); ok {
		run, err := h.ci.RunOf(c.Request.Context(), tenantID, id.ExchangeID)
		if err != nil {
			return a, err
		}
		a.CI = &builds.CI{PolicyID: id.PolicyID, ExchangeID: id.ExchangeID, Issuer: id.Issuer, Subject: id.Subject,
			Commit: run.Commit, Ref: run.Ref, RunURL: run.RunURL, Attested: run.Attested}
	}
	return a, nil
}

func (h *BuildsHandler) start(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	var in builds.StartInput
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, h.bodySize)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON body"})
		return
	}
	actor, err := h.actor(c, tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	b, created, err := h.builds.Start(c.Request.Context(), tenantID, actor, in)
	if err != nil {
		respondBuildError(c, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	c.JSON(status, gin.H{"build": b})
}

func (h *BuildsHandler) finish(c *gin.Context) {
	tenantID, id, ok := h.target(c)
	if !ok {
		return
	}
	var in builds.FinishInput
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, h.bodySize)
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid JSON body"})
		return
	}
	actor, err := h.actor(c, tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	b, err := h.builds.Finish(c.Request.Context(), tenantID, id, actor, in)
	if err != nil {
		respondBuildError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"build": b})
}

func (h *BuildsHandler) link(c *gin.Context) {
	tenantID, id, ok := h.target(c)
	if !ok {
		return
	}
	var body struct {
		ArtifactIDs []uuid.UUID `json:"artifact_ids"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, h.bodySize)
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "artifact_ids must be a list of artifact IDs"})
		return
	}
	actor, err := h.actor(c, tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	caller, _ := repoaccess.CallerFrom(c)
	check := func(ctx context.Context, repoID uuid.UUID) error {
		if h.access == nil {
			return nil
		}
		d, err := h.access.Check(ctx, caller, repoID, repoaccess.Write)
		switch {
		case err != nil:
			return err
		case d == repoaccess.Hidden:
			return fmt.Errorf("%w: some artifacts do not exist", builds.ErrNotFound)
		case d == repoaccess.Forbidden:
			return fmt.Errorf("%w: you cannot write to the repository of one of the artifacts", builds.ErrForbidden)
		}
		return nil
	}
	n, err := h.builds.Link(c.Request.Context(), tenantID, id, actor, body.ArtifactIDs, check)
	if err != nil {
		respondBuildError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"added": n})
}

func (h *BuildsHandler) list(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	f := builds.Filter{Name: c.Query("name"), Status: c.Query("status")}
	if v := c.Query("lifecycle_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid lifecycle ID"})
			return
		}
		f.Lifecycle = &id
	}
	if v := c.Query("verified"); v != "" {
		b := v == "true"
		f.Verified = &b
	}
	f.Limit, _ = strconv.Atoi(c.DefaultQuery("limit", "50"))
	f.Offset, _ = strconv.Atoi(c.DefaultQuery("offset", "0"))
	switch f.Status {
	case "", builds.StatusRunning, builds.StatusPassed, builds.StatusFailed, builds.StatusCancelled:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be running, passed, failed or cancelled"})
		return
	}
	list, total, err := h.builds.List(c.Request.Context(), tenantID, f)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"builds": list, "total": total})
}

func (h *BuildsHandler) names(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	names, err := h.builds.Names(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"names": names})
}

func (h *BuildsHandler) get(c *gin.Context) {
	tenantID, id, ok := h.target(c)
	if !ok {
		return
	}
	var hidden map[uuid.UUID]bool
	if caller, ok := repoaccess.CallerFrom(c); ok && h.access != nil {
		var err error
		if hidden, err = h.access.HiddenRepositories(c.Request.Context(), caller); err != nil {
			respondInternal(c, err, "")
			return
		}
	}
	d, err := h.builds.Detail(c.Request.Context(), tenantID, id, hidden)
	if err != nil {
		respondBuildError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"build": d})
}

func (h *BuildsHandler) forArtifact(c *gin.Context) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid artifact ID"})
		return
	}
	list, err := h.builds.ForArtifact(c.Request.Context(), tenantID, id, 20)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"builds": list})
}

func (h *BuildsHandler) target(c *gin.Context) (uuid.UUID, uuid.UUID, bool) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
		return uuid.Nil, uuid.Nil, false
	}
	id, err := uuid.Parse(c.Param("build_id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid build ID"})
		return uuid.Nil, uuid.Nil, false
	}
	return tenantID, id, true
}

// respondBuildError answers with the store's fixed messages; others are internal.
func respondBuildError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, builds.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, builds.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, builds.ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, builds.ErrConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, "")
	}
}

// BuildEvidence adapts the store for the pipeline policy check.
func BuildEvidence(st *builds.Store) func(ctx context.Context, tenantID, artifactID uuid.UUID) (*pipelinegate.BuildEvidence, error) {
	return func(ctx context.Context, tenantID, artifactID uuid.UUID) (*pipelinegate.BuildEvidence, error) {
		list, err := st.ForArtifact(ctx, tenantID, artifactID, 1)
		if err != nil || len(list) == 0 {
			return nil, err
		}
		b := list[0]
		return &pipelinegate.BuildEvidence{Name: b.Name, Number: b.Number, Status: b.Status, Verified: b.CIVerified}, nil
	}
}
