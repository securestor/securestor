package middleware

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/logger"
)

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

// RequestID gives every request an ID (a well-formed incoming X-Request-ID,
// or a new UUID) and a W3C trace context: the trace continues an incoming
// traceparent header, or starts here, and this service gets its own span.
// Both IDs go into the request's context, so every log record written with
// it carries them, and back to the caller in X-Request-ID and traceparent.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.GetHeader("X-Request-ID")
		if !requestIDPattern.MatchString(id) {
			id = uuid.NewString()
		}
		traceID, _, flags, ok := logger.ParseTraceparent(c.GetHeader("traceparent"))
		if !ok {
			traceID, flags = logger.NewTraceID(), "01"
		}
		ri := &logger.RequestInfo{RequestID: id, TraceID: traceID, SpanID: logger.NewSpanID()}

		c.Request.Header.Set("X-Request-ID", id)
		c.Request = c.Request.WithContext(logger.WithRequest(c.Request.Context(), ri))
		c.Set("request_id", id)
		c.Set("trace_id", traceID)
		c.Header("X-Request-ID", id)
		c.Header("traceparent", logger.Traceparent(traceID, ri.SpanID, flags))
		c.Next()
	}
}

// setLogPrincipal records the authenticated tenant and user on the request's
// log context (IDs only).
func setLogPrincipal(c *gin.Context, tenantID, userID string) {
	if ri := logger.RequestFrom(c.Request.Context()); ri != nil {
		ri.SetPrincipal(tenantID, userID)
	}
}

// routeOf names the request by its route template (/api/v1/artifacts/:id),
// never the raw path, which can hold names and query-string secrets.
func routeOf(c *gin.Context) string {
	if r := c.FullPath(); r != "" {
		return r
	}
	return "unmatched"
}

// AccessLog writes one structured record per request, replacing gin's text
// logger: route template, status, duration and size, at error level for 5xx,
// warn for 4xx and info otherwise. The client address is truncated (IPv4 to
// /24, IPv6 to /48): enough to spot abuse from a network, not to identify a
// person. The audit log keeps full addresses under its own access controls.
// Health and metrics probes are logged at debug level.
func AccessLog() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()

		status := c.Writer.Status()
		lvl := slog.LevelInfo
		switch {
		case status >= 500:
			lvl = slog.LevelError
		case status >= 400:
			lvl = slog.LevelWarn
		}
		route := routeOf(c)
		if lvl == slog.LevelInfo && isProbe(route) {
			lvl = slog.LevelDebug
		}
		ctx := c.Request.Context()
		if !slog.Default().Enabled(ctx, lvl) {
			return
		}
		attrs := []slog.Attr{
			slog.String("method", c.Request.Method),
			slog.String("route", route),
			slog.Int("status", status),
			slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
			slog.Int("bytes_out", max(c.Writer.Size(), 0)),
			slog.String("client_net", truncateIP(c.ClientIP())),
		}
		if len(c.Errors) > 0 {
			attrs = append(attrs, slog.String("error", c.Errors.Last().Error()))
		}
		slog.LogAttrs(ctx, lvl, "http request", attrs...)
	}
}

func isProbe(route string) bool {
	switch route {
	case "/api/v1/health/live", "/api/v1/health/ready", "/api/v1/health", "/metrics", "/health", "/healthz", "/readyz", "/livez":
		return true
	}
	return false
}

// truncateIP keeps the network part of an address.
func truncateIP(s string) string {
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return ip.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

// LogPanic is the gin recovery handler: it logs the panic and stack with the
// request's IDs and answers 500 (ScrubServerErrors and the access log see it).
func LogPanic(c *gin.Context, recovered any) {
	slog.ErrorContext(c.Request.Context(), "panic serving request",
		"route", routeOf(c), "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
	c.AbortWithStatus(http.StatusInternalServerError)
}
