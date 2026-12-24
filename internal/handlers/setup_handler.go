package handlers

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"

	"github.com/securestor/securestor/internal/middleware"
	"github.com/securestor/securestor/internal/repository"
)

type SetupHandler struct {
	repo *repository.SetupRepository
}

func NewSetupHandler(repo *repository.SetupRepository) *SetupHandler {
	return &SetupHandler{repo: repo}
}

// setupCallerUserID returns the caller's user ID when the auth middleware
// set one that is a UUID (API keys may carry other forms).
func setupCallerUserID(c *gin.Context) (uuid.UUID, bool) {
	v, ok := c.Get("user_id")
	if !ok {
		return uuid.Nil, false
	}
	switch id := v.(type) {
	case uuid.UUID:
		return id, id != uuid.Nil
	case string:
		parsed, err := uuid.Parse(id)
		return parsed, err == nil
	}
	return uuid.Nil, false
}

// setupCallerTenant returns the caller's tenant, if the request carries one.
func setupCallerTenant(c *gin.Context) (uuid.UUID, bool) {
	v, _ := c.Get("tenant_id")
	id, ok := v.(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// CheckDefaultPassword checks if the current user is using the default password
func (h *SetupHandler) CheckDefaultPassword(c *gin.Context) {
	// Get username from Gin context (set by auth middleware)
	username, exists := c.Get("username")
	if !exists {
		middleware.RespondWithUnauthorized(c, "User not authenticated")
		return
	}

	isDefaultPassword, err := h.mustChangePassword(c, username)
	if err != nil {
		middleware.RespondWithError(c, http.StatusInternalServerError, err, "Failed to check password status")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"is_default_password": isDefaultPassword,
	})
}

// mustChangePassword reports whether the account still uses a credential that was
// issued by bootstrap (force_password_change) or the legacy built-in "admin123".
func (h *SetupHandler) mustChangePassword(c *gin.Context, username interface{}) (bool, error) {
	ctx := c.Request.Context()
	var state repository.SetupPasswordState
	var err error
	if userID, ok := setupCallerUserID(c); ok {
		state, err = h.repo.PasswordStateByUserID(ctx, userID)
	} else if tenantID, ok := setupCallerTenant(c); ok {
		state, err = h.repo.PasswordStateByUsername(ctx, tenantID, fmt.Sprint(username))
	} else {
		return false, nil // no account to look up
	}
	if err != nil {
		return false, err
	}

	if state.ForcePasswordChange {
		return true, nil
	}
	if !state.PasswordHash.Valid {
		return false, nil
	}
	return bcrypt.CompareHashAndPassword([]byte(state.PasswordHash.String), []byte("admin123")) == nil, nil
}

type SetupTask struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	Completed   bool   `json:"completed"`
	Priority    string `json:"priority"` // critical, recommended, optional
	ActionURL   string `json:"action_url,omitempty"`
	ActionLabel string `json:"action_label,omitempty"`
}

type SetupStatus struct {
	Tasks               []SetupTask `json:"tasks"`
	AllCriticalComplete bool        `json:"all_critical_complete"`
}

// GetSetupStatus returns the status of initial setup tasks
func (h *SetupHandler) GetSetupStatus(c *gin.Context) {
	username, exists := c.Get("username")
	if !exists {
		middleware.RespondWithUnauthorized(c, "User not authenticated")
		return
	}

	var tasks []SetupTask

	// Task 1: Change default password
	isDefaultPassword, _ := h.mustChangePassword(c, username)

	tasks = append(tasks, SetupTask{
		Title:       "Change Initial Password",
		Description: "Your account still uses the password issued during setup. Please change it to secure your account.",
		Completed:   !isDefaultPassword,
		Priority:    "critical",
		ActionURL:   "#/profile/security",
		ActionLabel: "Change Password",
	})

	// Task 2: Create first repository
	var repoCount int
	if tenantID, ok := setupCallerTenant(c); ok {
		n, err := h.repo.CountRepositories(c.Request.Context(), tenantID)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "setup status: repository count failed", "error", err)
		}
		repoCount = n
	}

	tasks = append(tasks, SetupTask{
		Title:       "Create Your First Repository",
		Description: "Set up a repository to start managing your artifacts.",
		Completed:   repoCount > 0,
		Priority:    "recommended",
		ActionURL:   "#/repositories",
		ActionLabel: "Create Repository",
	})

	// Check if all critical tasks are complete
	allCriticalComplete := true
	for _, task := range tasks {
		if task.Priority == "critical" && !task.Completed {
			allCriticalComplete = false
			break
		}
	}

	status := SetupStatus{
		Tasks:               tasks,
		AllCriticalComplete: allCriticalComplete,
	}

	c.JSON(http.StatusOK, status)
}
