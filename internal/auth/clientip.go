package auth

import "context"

type clientIPKey struct{}

// WithClientIP records the caller's IP address (as resolved from trusted
// proxies) in ctx, for checks such as lockout that run below the HTTP layer.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// ClientIP returns the IP address recorded by WithClientIP, or "unknown".
func ClientIP(ctx context.Context) string {
	if ip, ok := ctx.Value(clientIPKey{}).(string); ok && ip != "" {
		return ip
	}
	return "unknown"
}
