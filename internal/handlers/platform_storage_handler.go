package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
	"github.com/securestor/securestor/internal/storagemove"
)

// storageSettings are the server's object store settings, without secrets.
type storageSettings struct {
	Backend          string `json:"backend"`
	Bucket           string `json:"bucket"`
	Prefix           string `json:"prefix,omitempty"`
	Region           string `json:"region,omitempty"`
	Endpoint         string `json:"endpoint,omitempty"`
	PathStyle        bool   `json:"path_style,omitempty"`
	SSE              string `json:"sse,omitempty"`
	KMSKeyID         string `json:"kms_key_id,omitempty"`
	AccountURL       string `json:"account_url,omitempty"`
	ConnectionString bool   `json:"connection_string,omitempty"` // one is set
}

// Storage reports where artifacts are stored, the settings behind it, and the
// object store that was connected here, if any.
func (h *PlatformHandler) Storage(c *gin.Context) {
	out := gin.H{}
	if h.sources.Storage != nil {
		st := h.sources.Storage(c.Request.Context())
		status, message := storageStatus(st)
		out["storage"], out["status"], out["message"] = st, status, message
	}
	if cfg := storage.ObjectStoreConfigFromEnv(); cfg.Enabled() {
		out["settings"] = storageSettings{
			Backend: cfg.Backend, Bucket: cfg.Bucket, Prefix: cfg.Prefix, Region: cfg.Region, Endpoint: withoutLogin(cfg.Endpoint),
			PathStyle: cfg.ForcePathStyle, SSE: cfg.SSE, KMSKeyID: cfg.KMSKeyID, AccountURL: withoutLogin(cfg.AccountURL),
			ConnectionString: cfg.ConnectionString != "",
		}
	}
	if m := h.sources.Move; m != nil {
		connection, err := m.Status(c.Request.Context())
		if err != nil {
			respondInternal(c, err, "Failed to load the storage connection")
			return
		}
		out["store"], out["connection"], out["can_save_keys"] = m.Store, connection, m.CanSaveKeys()
	}
	c.JSON(http.StatusOK, out)
}

// withoutLogin removes a password or signature somebody put in an address.
func withoutLogin(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "not a valid address"
	}
	u.User, u.RawQuery, u.Fragment = nil, "", ""
	return u.String()
}

// storageRequest describes an object store.
type storageRequest struct {
	Current          bool   `json:"current"`
	Backend          string `json:"backend"`
	Bucket           string `json:"bucket"`
	Prefix           string `json:"prefix"`
	Region           string `json:"region"`
	Endpoint         string `json:"endpoint"`
	PathStyle        bool   `json:"path_style"`
	SSE              string `json:"sse"`
	KMSKeyID         string `json:"kms_key_id"`
	AccessKeyID      string `json:"access_key_id"`
	SecretAccessKey  string `json:"secret_access_key"`
	GCSCredentials   string `json:"gcs_credentials"`
	AccountURL       string `json:"account_url"`
	ConnectionString string `json:"connection_string"`
}

func (req storageRequest) check() storage.ObjectStoreCheck {
	return storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{
			Backend: req.Backend, Bucket: strings.TrimSpace(req.Bucket), Prefix: strings.TrimSpace(req.Prefix),
			Region: strings.TrimSpace(req.Region), Endpoint: strings.TrimSpace(req.Endpoint), ForcePathStyle: req.PathStyle,
			SSE: req.SSE, KMSKeyID: strings.TrimSpace(req.KMSKeyID),
			AccountURL: strings.TrimSpace(req.AccountURL), ConnectionString: strings.TrimSpace(req.ConnectionString),
		},
		AccessKeyID: strings.TrimSpace(req.AccessKeyID), SecretAccessKey: strings.TrimSpace(req.SecretAccessKey),
		GCSCredentials: strings.TrimSpace(req.GCSCredentials),
	}
}

// TestStorage writes, reads, lists and deletes a small object in an object
// store: the server's own one ("current"), or the one described in the
// request. Nothing is saved, and the answer never repeats a secret.
func (h *PlatformHandler) TestStorage(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var req storageRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}
	if req.Current {
		if m := h.sources.Move; m != nil && m.Store == storagemove.OnObjectStore {
			res, err := m.Check(c.Request.Context())
			storageAnswer(c, res, err)
			return
		}
		res, err := storage.CheckObjectStoreFromEnv(c.Request.Context())
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"result": res})
		return
	}
	check := req.check()
	res, err := check.Run(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Check the settings: " + err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"result": res, "env": check.Env()})
}

// storageAnswer reports a connection test, a refusal in words for the person
// who asked, or an internal error.
func storageAnswer(c *gin.Context, res *storage.CheckResult, err error) {
	var refused *storagemove.Refused
	switch {
	case errors.As(err, &refused):
		c.JSON(http.StatusConflict, gin.H{"error": refused.Message})
	case err != nil:
		respondInternal(c, err, "The storage could not be changed. The server's log has the details.")
	case res != nil:
		c.JSON(http.StatusOK, gin.H{"result": res})
	default:
		c.JSON(http.StatusOK, gin.H{})
	}
}

func (h *PlatformHandler) storageRequest(c *gin.Context) (check storage.ObjectStoreCheck, ok bool) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	var req storageRequest
	if !h.canMove(c) {
		return check, false
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return check, false
	}
	return req.check(), true
}

func (h *PlatformHandler) canMove(c *gin.Context) bool {
	if h.sources.Move == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Not available on this server"})
		return false
	}
	return true
}

// ConnectStorage tests an object store and saves it. Artifacts stay where they
// are until they are copied and the storage is switched.
func (h *PlatformHandler) ConnectStorage(c *gin.Context) {
	if check, ok := h.storageRequest(c); ok {
		res, err := h.sources.Move.Connect(c.Request.Context(), check, c.GetString("username"))
		storageAnswer(c, res, err)
	}
}

// StorageCredentials replaces the saved credentials of the connected store.
func (h *PlatformHandler) StorageCredentials(c *gin.Context) {
	if check, ok := h.storageRequest(c); ok {
		res, err := h.sources.Move.SetCredentials(c.Request.Context(), check)
		storageAnswer(c, res, err)
	}
}

func (h *PlatformHandler) storageStep(c *gin.Context, step func(context.Context) error) {
	if h.canMove(c) {
		storageAnswer(c, nil, step(c.Request.Context()))
	}
}

// CopyStorage starts copying the artifacts to the connected store.
func (h *PlatformHandler) CopyStorage(c *gin.Context) {
	h.storageStep(c, func(ctx context.Context) error { return h.sources.Move.Copy(ctx) })
}

// SwitchStorage copies what is new, pauses uploads and makes the connected
// store the one to use after a restart.
func (h *PlatformHandler) SwitchStorage(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<10)
	var req struct {
		AcceptUnreadable int `json:"accept_unreadable"` // damaged files that stay behind
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request"})
		return
	}
	h.storageStep(c, func(ctx context.Context) error { return h.sources.Move.Switch(ctx, req.AcceptUnreadable) })
}

// CancelStorage stops the copying or the switch.
func (h *PlatformHandler) CancelStorage(c *gin.Context) {
	h.storageStep(c, func(ctx context.Context) error { return h.sources.Move.Cancel(ctx) })
}

// DisconnectStorage forgets the connected store. Copies in it stay.
func (h *PlatformHandler) DisconnectStorage(c *gin.Context) {
	h.storageStep(c, func(ctx context.Context) error { return h.sources.Move.Disconnect(ctx) })
}
