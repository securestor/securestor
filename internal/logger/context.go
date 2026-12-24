package logger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

// RequestInfo identifies one request in its logs. It is stored once, as a
// pointer, when the request starts; middleware later fills in the tenant and
// user once authentication has run, and every log call made with the
// request's context (or one derived from it) picks them up.
type RequestInfo struct {
	RequestID string
	TraceID   string // W3C trace context, 32 hex digits
	SpanID    string // this service's span, 16 hex digits

	mu       sync.RWMutex
	tenantID string
	userID   string
}

// SetPrincipal records who the request acts for (IDs only, never names).
func (ri *RequestInfo) SetPrincipal(tenantID, userID string) {
	ri.mu.Lock()
	ri.tenantID, ri.userID = tenantID, userID
	ri.mu.Unlock()
}

func (ri *RequestInfo) principal() (string, string) {
	ri.mu.RLock()
	defer ri.mu.RUnlock()
	return ri.tenantID, ri.userID
}

type requestKey struct{}

// WithRequest returns ctx carrying ri.
func WithRequest(ctx context.Context, ri *RequestInfo) context.Context {
	return context.WithValue(ctx, requestKey{}, ri)
}

// RequestFrom returns the request's info, or nil outside a request.
func RequestFrom(ctx context.Context) *RequestInfo {
	ri, _ := ctx.Value(requestKey{}).(*RequestInfo)
	return ri
}

func requestAttrs(ctx context.Context) []slog.Attr {
	ri := RequestFrom(ctx)
	if ri == nil {
		return nil
	}
	attrs := make([]slog.Attr, 0, 5)
	if ri.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", ri.RequestID))
	}
	if ri.TraceID != "" {
		attrs = append(attrs, slog.String("trace_id", ri.TraceID), slog.String("span_id", ri.SpanID))
	}
	tenant, user := ri.principal()
	if tenant != "" {
		attrs = append(attrs, slog.String("tenant_id", tenant))
	}
	if user != "" {
		attrs = append(attrs, slog.String("user_id", user))
	}
	return attrs
}

var traceparentRE = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

// ParseTraceparent returns the trace ID and parent span ID of a W3C
// traceparent header (https://www.w3.org/TR/trace-context/), or ok=false.
func ParseTraceparent(h string) (traceID, parentID, flags string, ok bool) {
	m := traceparentRE.FindStringSubmatch(strings.TrimSpace(h))
	if m == nil || m[1] == "ff" || m[2] == strings.Repeat("0", 32) || m[3] == strings.Repeat("0", 16) {
		return "", "", "", false
	}
	return m[2], m[3], m[4], true
}

// Traceparent formats this service's span for the response and outgoing calls.
func Traceparent(traceID, spanID, flags string) string {
	if flags == "" {
		flags = "01"
	}
	return "00-" + traceID + "-" + spanID + "-" + flags
}

// NewTraceID returns 16 random bytes in hex.
func NewTraceID() string { return randomHex(16) }

// NewSpanID returns 8 random bytes in hex.
func NewSpanID() string { return randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}
