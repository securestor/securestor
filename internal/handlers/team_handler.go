package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/promotion"
)

// Teams own projects; see PromotionHandler for the routes.

func (h *PromotionHandler) listTeams(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	list, err := h.store.Teams(c.Request.Context(), tenantID)
	if err != nil {
		respondInternal(c, err, "")
		return
	}
	c.JSON(http.StatusOK, gin.H{"teams": list})
}

func (h *PromotionHandler) getTeam(c *gin.Context) {
	tenantID, id, ok := h.teamOf(c)
	if !ok {
		return
	}
	t, err := h.store.Team(c.Request.Context(), tenantID, id)
	respondTeam(c, http.StatusOK, t, err)
}

func (h *PromotionHandler) createTeam(c *gin.Context) {
	tenantID, ok := h.tenant(c)
	if !ok {
		return
	}
	h.saveTeam(c, http.StatusCreated, tenantID, nil)
}

func (h *PromotionHandler) updateTeam(c *gin.Context) {
	if tenantID, id, ok := h.teamOf(c); ok {
		h.saveTeam(c, http.StatusOK, tenantID, &id)
	}
}

func (h *PromotionHandler) saveTeam(c *gin.Context, status int, tenantID uuid.UUID, id *uuid.UUID) {
	var in promotion.TeamInput
	if !bindBody(c, &in) {
		return
	}
	t, err := h.store.SaveTeam(c.Request.Context(), tenantID, promotionActor(c).UserID, id, in)
	respondTeam(c, status, t, err)
}

func (h *PromotionHandler) deleteTeam(c *gin.Context) {
	tenantID, id, ok := h.teamOf(c)
	if !ok {
		return
	}
	if err := h.store.DeleteTeam(c.Request.Context(), tenantID, id); err != nil {
		respondPromotionError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *PromotionHandler) setTeamProjects(c *gin.Context) {
	tenantID, id, ok := h.teamOf(c)
	if !ok {
		return
	}
	var in promotion.TeamProjectsInput
	if !bindBody(c, &in) {
		return
	}
	t, err := h.store.SetTeamProjects(c.Request.Context(), tenantID, id, in)
	respondTeam(c, http.StatusOK, t, err)
}

func (h *PromotionHandler) teamOf(c *gin.Context) (tenantID, id uuid.UUID, ok bool) {
	if tenantID, ok = h.tenant(c); !ok {
		return
	}
	id, ok = uuidParam(c, "team_id", "team")
	return
}

func respondTeam(c *gin.Context, status int, t *promotion.Team, err error) {
	if err != nil {
		respondPromotionError(c, err)
		return
	}
	c.JSON(status, gin.H{"team": t})
}
