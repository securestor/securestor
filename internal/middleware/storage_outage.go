package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/storage"
)

// StorageOutage answers 503 instead of 500 when a request failed because the
// storage of its files does not answer, so that clients try again later.
func StorageOutage() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx, noted := storage.WithOutageNote(c.Request.Context())
		c.Request = c.Request.WithContext(ctx)
		c.Writer = &outageWriter{c.Writer, noted}
		c.Next()
	}
}

type outageWriter struct {
	gin.ResponseWriter
	noted func() bool
}

func (w *outageWriter) WriteHeader(code int) {
	if code == http.StatusInternalServerError && !w.Written() && w.noted() {
		code = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "30")
	}
	w.ResponseWriter.WriteHeader(code)
}
