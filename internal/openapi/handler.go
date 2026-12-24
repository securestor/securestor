package openapi

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

// Handler serves the OpenAPI document. The document is built once, on the
// first request, from routes(): by then every route is registered, so the
// handler can be mounted like any other route during setup. It answers
// with an ETag (and 304 for a matching If-None-Match) and
// Cache-Control: no-cache, so clients revalidate after an upgrade.
//
// The document contains only route shapes and schemas, no tenant data, so
// it is safe to serve without authentication.
func Handler(routes func() []gin.RouteInfo, info Info) gin.HandlerFunc {
	var (
		once sync.Once
		body []byte
		etag string
		fail error
	)
	load := func() {
		doc, err := Build(routes(), info)
		if err != nil {
			fail = err
			slog.Error("OpenAPI document could not be built", "component", "openapi", "error", err)
			return
		}
		if len(doc.Unmatched) > 0 {
			slog.Warn("OpenAPI overlay documents operations that are not registered; they are left out",
				"component", "openapi", "operations", doc.Unmatched)
		}
		if body, err = doc.JSON(); err != nil {
			fail = err
			slog.Error("OpenAPI document could not be encoded", "component", "openapi", "error", err)
			return
		}
		sum := sha256.Sum256(body)
		etag = `"` + hex.EncodeToString(sum[:16]) + `"`
	}
	return func(c *gin.Context) {
		once.Do(load)
		if fail != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "OpenAPI document unavailable"})
			return
		}
		h := c.Writer.Header()
		h.Set("ETag", etag)
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		if etagMatches(c.GetHeader("If-None-Match"), etag) {
			c.Status(http.StatusNotModified)
			return
		}
		c.Data(http.StatusOK, "application/json", body)
	}
}

// etagMatches implements the weak comparison of If-None-Match.
func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, t := range strings.Split(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == "*" || t == etag {
			return true
		}
	}
	return false
}
