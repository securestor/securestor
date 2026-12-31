package handlers

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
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

// Storage reports where artifacts are stored, the settings behind it.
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
	CACert           string `json:"ca_cert"`
	PartSizeMB       int    `json:"part_size_mb"`
}

func (req storageRequest) check() storage.ObjectStoreCheck {
	return storage.ObjectStoreCheck{
		ObjectStoreConfig: storage.ObjectStoreConfig{
			Backend: req.Backend, Bucket: strings.TrimSpace(req.Bucket), Prefix: strings.TrimSpace(req.Prefix),
			Region: strings.TrimSpace(req.Region), Endpoint: strings.TrimSpace(req.Endpoint), ForcePathStyle: req.PathStyle,
			SSE: req.SSE, KMSKeyID: strings.TrimSpace(req.KMSKeyID),
			AccountURL: strings.TrimSpace(req.AccountURL), ConnectionString: strings.TrimSpace(req.ConnectionString),
			PartSizeMB: req.PartSizeMB,
		},
		AccessKeyID: strings.TrimSpace(req.AccessKeyID), SecretAccessKey: strings.TrimSpace(req.SecretAccessKey),
		GCSCredentials: strings.TrimSpace(req.GCSCredentials), CACert: strings.TrimSpace(req.CACert),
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
