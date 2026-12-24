package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/scheduler"
)

// GetSchedulerStatus handles GET /compliance/scheduler/status: the jobs on
// the server that answers. With several servers only one runs them.
func (h *ComplianceHandler) GetSchedulerStatus(c *gin.Context) {
	if h.scheduler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "This server has no compliance scheduler"})
		return
	}
	c.JSON(http.StatusOK, h.scheduler.Status())
}

// TriggerSchedulerJob handles POST /compliance/scheduler/trigger. The job
// starts and the answer does not wait for it.
func (h *ComplianceHandler) TriggerSchedulerJob(c *gin.Context) {
	if h.scheduler == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "This server has no compliance scheduler"})
		return
	}
	var req struct {
		JobType string `json:"job_type" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "job_type is required"})
		return
	}
	switch err := h.scheduler.Trigger(req.JobType); {
	case errors.Is(err, scheduler.ErrUnknownJob):
		c.JSON(http.StatusBadRequest, gin.H{"error": "There is no such job"})
	case errors.Is(err, scheduler.ErrJobRunning):
		c.JSON(http.StatusConflict, gin.H{"error": "This job is already running"})
	case errors.Is(err, scheduler.ErrSchedulerNotRunning):
		c.JSON(http.StatusConflict, gin.H{"error": "The jobs do not run on this server right now; another server may be running them"})
	case err != nil:
		respondInternal(c, err, "Failed to start the job")
	default:
		c.JSON(http.StatusAccepted, gin.H{"job_type": req.JobType, "status": "started"})
	}
}
