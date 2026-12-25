package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/repoaccess"
)

// PromotionHandler serves lifecycles and promotions:
//
//	GET/POST          /lifecycles                                  list, create (artifact admins)
//	GET/PUT/DELETE    /lifecycles/:lifecycle                       one, replace, delete (by name or ID)
//	GET               /projects                                    ?q=&lifecycle=&team=&status=&limit=&offset=  where each project is
//	GET/POST          /teams                                       list, create (artifact admins)
//	GET/PUT/DELETE    /teams/:team_id                              one with its projects, replace, delete
//	PUT               /teams/:team_id/projects                     {add?, remove?}
//	GET               /lifecycles/:lifecycle/board                 ?build=  stages, current builds, pending, recent
//	POST              /lifecycles/:lifecycle/stages/:stage/rollback {build?, build_id?, reason}
//	GET               /lifecycles/:lifecycle/stages/:stage/publications       product releases and device updates of its builds
//	POST              /lifecycles/:lifecycle/stages/:stage/publications/retry {project}
//	GET               /builds/:build_id/releases                   product releases and device updates of a build
//	GET               /lifecycles/:lifecycle/stages/:stage/artifacts/:name  ?build=  redirect to the current build's artifact
//	GET               /builds/:build_id/promotion-check?stage=      dry run of a stage's gate
//	POST              /builds/:build_id/promote                    {stage, reason?, override?, idempotency_key?}
//	GET               /promotions                                  ?status=&build=&build_id=&lifecycle_id=&stage=&before=
//	GET               /promotions?awaiting=me                      ?q=&team=&lifecycle_id=&limit=&offset=
//	GET               /promotions/:promotion_id
//	GET               /promotions/:promotion_id/proof              its signed proof
//	GET               /promotions/keys                             ?format=pem  the keys that verify proofs
//	GET               /builds/:build_id/evidence                   ZIP: records, proofs, attestations, keys
//	POST              /promotions/:promotion_id/approvals          {decision: approve|reject, comment?}
//	POST              /promotions/:promotion_id/cancel
//	GET/PUT/DELETE    /repositories/:id/stage-view                 {lifecycle, stage}
type PromotionHandler struct {
	store    *promotion.Store
	engine   *promotion.Engine
	evidence EvidenceSources
}

// NewPromotionHandler creates the handler.
func NewPromotionHandler(engine *promotion.Engine, evidence EvidenceSources) *PromotionHandler {
	return &PromotionHandler{store: engine.Store, engine: engine, evidence: evidence}
}

// RegisterRoutes registers the routes.
func (h *PromotionHandler) RegisterRoutes(rg *gin.RouterGroup) {
	rg.GET("/projects", h.listProjects)
	rg.GET("/teams", h.listTeams)
	rg.POST("/teams", h.createTeam)
	rg.GET("/teams/:team_id", h.getTeam)
	rg.PUT("/teams/:team_id", h.updateTeam)
	rg.DELETE("/teams/:team_id", h.deleteTeam)
	rg.PUT("/teams/:team_id/projects", h.setTeamProjects)
	rg.GET("/lifecycles", h.listLifecycles)
	rg.POST("/lifecycles", h.createLifecycle)
	rg.GET("/lifecycles/:lifecycle", h.getLifecycle)
	rg.PUT("/lifecycles/:lifecycle", h.updateLifecycle)
	rg.DELETE("/lifecycles/:lifecycle", h.deleteLifecycle)
	rg.GET("/lifecycles/:lifecycle/board", h.board)
	rg.POST("/lifecycles/:lifecycle/stages/:stage/rollback", h.rollback)
	rg.GET("/lifecycles/:lifecycle/stages/:stage/artifacts/:name", h.currentArtifact)
	rg.GET("/lifecycles/:lifecycle/stages/:stage/publications", h.publications)
	rg.POST("/lifecycles/:lifecycle/stages/:stage/publications/retry", h.retryPublication)
	rg.GET("/builds/:build_id/releases", h.buildReleases)
	rg.GET("/builds/:build_id/promotion-check", h.check)
	rg.POST("/builds/:build_id/promote", h.promote)
	rg.GET("/promotions", h.listPromotions)
	rg.GET("/promotions/keys", h.proofKeys)
	rg.GET("/promotions/:promotion_id", h.getPromotion)
	rg.GET("/promotions/:promotion_id/proof", h.getProof)
	rg.GET("/builds/:build_id/evidence", h.getEvidence)
	rg.POST("/promotions/:promotion_id/approvals", h.decide)
	rg.POST("/promotions/:promotion_id/cancel", h.cancel)
	rg.GET("/repositories/:id/stage-view", h.getView)
	rg.PUT("/repositories/:id/stage-view", h.setView)
	rg.DELETE("/repositories/:id/stage-view", h.clearView)
}

func promotionActor(c *gin.Context) promotion.Actor {
	v, _ := c.Get("user_id")
	uid, _ := v.(uuid.UUID)
	return promotion.Actor{UserID: uid, Admin: middleware.CallerIsAdmin(c), Manager: middleware.CallerManagesReleases(c)}
}

func respondPromotionError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, promotion.ErrInvalid):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
	case errors.Is(err, promotion.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, promotion.ErrForbidden):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	case errors.Is(err, promotion.ErrConflict):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		respondInternal(c, err, "")
	}
}

func bindBody(c *gin.Context, v any) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	if err := c.ShouldBindJSON(v); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": bodyProblem(err)})
		return false
	}
	return true
}

// bodyProblem says what is wrong with a request body in words the caller can
// act on, without echoing the decoder's own error text.
func bodyProblem(err error) string {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntaxErr):
		return fmt.Sprintf("Invalid JSON body: syntax error at byte %d", syntaxErr.Offset)
	case errors.As(err, &typeErr) && typeErr.Field != "":
		return fmt.Sprintf("Invalid JSON body: %s has the wrong type (expected %s)", typeErr.Field, typeErr.Type.String())
	case strings.Contains(err.Error(), "UUID"):
		// uuid.UUID fields (approver_group_id, promoter_group_id, …) report no field name
		return "Invalid JSON body: an ID field (such as approver_group_id) is empty or not a valid ID"
	default:
		return "Invalid JSON body"
	}
}

func uuidParam(c *gin.Context, name, what string) (uuid.UUID, bool) {
	id, err := uuid.Parse(c.Param(name))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid " + what + " ID"})
		return uuid.Nil, false
	}
	return id, true
}

// uuidQuery reads an optional ID from the query. False: the answer was sent.
func uuidQuery(c *gin.Context, key string, dst **uuid.UUID) bool {
	v := c.Query(key)
	if v == "" {
		return true
	}
	id, err := uuid.Parse(v)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid " + key})
		return false
	}
	*dst = &id
	return true
}

// pageQuery reads limit and offset. False: the answer was sent.
func pageQuery(c *gin.Context, limit, offset *int) bool {
	for key, dst := range map[string]*int{"limit": limit, "offset": offset} {
		v := c.Query(key)
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1_000_000 {
			c.JSON(http.StatusBadRequest, gin.H{"error": key + " must be a number from 0 to 1000000"})
			return false
		}
		*dst = n
	}
	return true
}

func (h *PromotionHandler) tenant(c *gin.Context) (uuid.UUID, bool) {
	tenantID, ok := tenantFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "No tenant context found"})
	}
	return tenantID, ok
}

// ---- lifecycles ------------------------------------------------------------

func (h *PromotionHandler) listLifecycles(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	list, err := h.store.List(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	if list == nil {
		list = []promotion.Lifecycle{}
	}
	c.JSON(http.StatusOK, gin.H{"lifecycles": list})
}

func (h *PromotionHandler) getLifecycle(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	l, err := h.store.Get(c.Request.Context(), tenantID, c.Param("lifecycle"))
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"lifecycle": l})
}

func (h *PromotionHandler) createLifecycle(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	var in promotion.LifecycleInput
	if !bindBody(c, &in) {
		return
	}
	if !mayStartRollouts(c, in, nil) {
		return
	}
	l, err := h.store.Create(c.Request.Context(), tenantID, promotionActor(c).UserID, in)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"lifecycle": l})
}

func (h *PromotionHandler) updateLifecycle(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	var in promotion.LifecycleInput
	if !bindBody(c, &in) {
		return
	}
	cur, err := h.store.Get(c.Request.Context(), tenantID, c.Param("lifecycle"))
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	if !mayStartRollouts(c, in, cur) {
		return
	}
	l, err := h.store.Update(c.Request.Context(), tenantID, c.Param("lifecycle"), in)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	h.engine.Kick()
	c.JSON(http.StatusOK, gin.H{"lifecycle": l})
}

// mayStartRollouts: a stage that sends builds to devices is set up by an
// administrator, like a rollout itself; an API key needs an administration scope.
// False: the answer was sent.
func mayStartRollouts(c *gin.Context, in promotion.LifecycleInput, cur *promotion.Lifecycle) bool {
	if in.StartsRollouts(cur) && !middleware.CallerActsAsAdmin(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": "Only administrators connect a stage to a device update channel"})
		return false
	}
	return true
}

// publications says what became of the stage's builds: product releases and device
// updates.
func (h *PromotionHandler) publications(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	hidden, err := repoaccess.HiddenFor(c)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	list, err := h.store.Publications(c.Request.Context(), tenantID, c.Param("lifecycle"), c.Param("stage"), hidden)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"publications": list})
}

func (h *PromotionHandler) retryPublication(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	var in struct {
		Project string `json:"project"`
	}
	if !bindBody(c, &in) {
		return
	}
	if err := h.engine.RetryPublication(c.Request.Context(), tenantID, c.Param("lifecycle"), c.Param("stage"), in.Project); err != nil {
		respondPromotionError(c, err)
		return
	}
	c.Status(http.StatusAccepted)
}

func (h *PromotionHandler) buildReleases(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "build_id", "build")
	if !ok {
		return
	}
	hidden, err := repoaccess.HiddenFor(c)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	out, err := h.store.Releases(c.Request.Context(), tenantID, []uuid.UUID{id}, hidden)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, out[id])
}

func (h *PromotionHandler) deleteLifecycle(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	if err := h.store.Delete(c.Request.Context(), tenantID, c.Param("lifecycle")); err != nil {
		respondPromotionError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

// listProjects answers "what is where": each project's current build in each
// stage of its lifecycle.
func (h *PromotionHandler) listProjects(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	q := promotion.ProjectQuery{Search: c.Query("q"), Lifecycle: c.Query("lifecycle"), Status: c.Query("status")}
	if !uuidQuery(c, "team", &q.Team) || !pageQuery(c, &q.Limit, &q.Offset) {
		return
	}
	page, err := h.store.Projects(c.Request.Context(), tenantID, q)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, page)
}

func (h *PromotionHandler) board(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	b, err := h.store.Board(c.Request.Context(), tenantID, c.Param("lifecycle"), c.Query("build"))
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"board": b})
}

func (h *PromotionHandler) rollback(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	var in promotion.RollbackInput
	if !bindBody(c, &in) {
		return
	}
	p, err := h.engine.Rollback(c.Request.Context(), tenantID, promotionActor(c), c.Param("lifecycle"), c.Param("stage"), in)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"promotion": p})
}

// currentArtifact redirects to the download of the artifact named name in
// the stage's current build; the download applies repository permissions
// and the download policy as usual.
func (h *PromotionHandler) currentArtifact(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, err := h.store.CurrentArtifact(c.Request.Context(), tenantID, c.Param("lifecycle"), c.Param("stage"), c.Param("name"), c.Query("build"))
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Header("X-SecureStor-Artifact-ID", id.String())
	c.Redirect(http.StatusFound, "/api/v1/artifacts/"+url.PathEscape(id.String())+"/download")
}

// ---- promotions ------------------------------------------------------------

func (h *PromotionHandler) check(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "build_id", "build")
	if !ok {
		return
	}
	res, err := h.engine.Check(c.Request.Context(), tenantID, id, c.Query("stage"))
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

// promote answers 200 when the build entered the stage, 202 when the
// promotion waits (checks, soak time, approvals) and 409 when a check failed;
// each with the promotion and its checks.
func (h *PromotionHandler) promote(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "build_id", "build")
	if !ok {
		return
	}
	var in promotion.RequestInput
	if !bindBody(c, &in) {
		return
	}
	if key := c.GetHeader("Idempotency-Key"); key != "" && in.IdempotencyKey == "" {
		in.IdempotencyKey = key
	}
	p, created, err := h.engine.Request(c.Request.Context(), tenantID, promotionActor(c), id, in)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	res := gin.H{"promotion": p, "created": created}
	if code := promotionStatus(p); code == http.StatusConflict {
		res["error"] = failureSummary(p)
		c.JSON(code, res)
	} else {
		c.JSON(code, res)
	}
}

// failureSummary names the checks that stopped a promotion (their fixed,
// user-facing details).
func failureSummary(p *promotion.Promotion) string {
	var failed []string
	for _, ch := range p.Checks {
		if ch.Status == promotion.CheckFail {
			msg := ch.Name
			if ch.Detail != "" {
				msg += ": " + ch.Detail
			}
			failed = append(failed, msg)
		}
	}
	if len(failed) == 0 {
		return "Promotion " + p.Status
	}
	return "Promotion " + p.Status + ": " + strings.Join(failed, "; ")
}

func promotionStatus(p *promotion.Promotion) int {
	switch p.Status {
	case promotion.StatusPromoted:
		return http.StatusOK
	case promotion.StatusPending:
		return http.StatusAccepted
	}
	return http.StatusConflict
}

func (h *PromotionHandler) listPromotions(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	if c.Query("awaiting") == "me" {
		q := promotion.AwaitingQuery{Search: c.Query("q")}
		if !uuidQuery(c, "team", &q.Team) || !uuidQuery(c, "lifecycle_id", &q.Lifecycle) || !pageQuery(c, &q.Limit, &q.Offset) {
			return
		}
		list, total, err := h.engine.AwaitingApproval(c.Request.Context(), tenantID, promotionActor(c), q)
		if err != nil {
			respondInternal(c, err, "")
			return
		}
		c.JSON(http.StatusOK, gin.H{"promotions": list, "total": total})
		return
	}
	f := promotion.PromotionFilter{Status: c.Query("status"), Stage: c.Query("stage"), Build: c.Query("build")}
	switch f.Status {
	case "", promotion.StatusPending, promotion.StatusPromoted, promotion.StatusFailed, promotion.StatusRejected, promotion.StatusCancelled,
		promotion.StatusDecided:
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "status must be pending, promoted, failed, rejected, cancelled or decided"})
		return
	}
	if !uuidQuery(c, "build_id", &f.BuildID) || !uuidQuery(c, "lifecycle_id", &f.Lifecycle) || !uuidQuery(c, "before", &f.Before) {
		return
	}
	f.Limit, _ = strconv.Atoi(c.DefaultQuery("limit", "50"))
	list, err := h.store.Promotions(c.Request.Context(), tenantID, f)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"promotions": list})
}

func (h *PromotionHandler) getPromotion(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "promotion_id", "promotion")
	if !ok {
		return
	}
	p, err := h.store.Promotion(c.Request.Context(), tenantID, id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"promotion": p})
}

func (h *PromotionHandler) decide(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "promotion_id", "promotion")
	if !ok {
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if !bindBody(c, &body) {
		return
	}
	p, err := h.engine.Decide(c.Request.Context(), tenantID, promotionActor(c), id, body.Decision, body.Comment)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"promotion": p})
}

func (h *PromotionHandler) cancel(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "promotion_id", "promotion")
	if !ok {
		return
	}
	p, err := h.engine.Cancel(c.Request.Context(), tenantID, promotionActor(c), id)
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"promotion": p})
}

// ---- stage views -----------------------------------------------------------

func (h *PromotionHandler) getView(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "id", "repository")
	if !ok {
		return
	}
	v, err := h.store.ViewOf(c.Request.Context(), tenantID, id)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"stage_view": v})
}

func (h *PromotionHandler) setView(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "id", "repository")
	if !ok {
		return
	}
	var body promotion.View
	if !bindBody(c, &body) {
		return
	}
	if err := h.store.SetView(c.Request.Context(), tenantID, id, body.Lifecycle, body.Stage); err != nil {
		respondPromotionError(c, err)
		return
	}
	v, err := h.store.ViewOf(c.Request.Context(), tenantID, id)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"stage_view": v})
}

func (h *PromotionHandler) clearView(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	id, ok := uuidParam(c, "id", "repository")
	if !ok {
		return
	}
	if err := h.store.ClearView(c.Request.Context(), tenantID, id); err != nil {
		respondInternal(c, err, "")
		return
	}
	c.Status(http.StatusNoContent)
}
