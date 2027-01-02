package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/license"
)

// Entitlements is the part of the license manager the guard needs.
type Entitlements interface {
	CheckFeature(featureCode string) *license.FeatureGateResult
	GetCapabilities() *license.LicenseCapabilities
	ContentWritesAllowed() error
}

// EntitlementGuard applies the installation's license to /api/v1: paid
// features need a license tier that includes them, and creating tenants,
// repositories or content respects the limits signed into the license.
// The rules of the core's routes live in one table (entitlementRuleFor) so they
// can be reviewed and tested together; modules state their own.
type EntitlementGuard struct {
	license Entitlements
	// Count returns the live installation-wide count of "tenants" or
	// "repositories". If nil, those limits are not enforced.
	Count func(ctx context.Context, resource string) (int64, error)
	// Modules holds the paid features modules state for their own routes.
	Modules ModuleRules
}

func NewEntitlementGuard(entitlements Entitlements, count func(ctx context.Context, resource string) (int64, error)) *EntitlementGuard {
	return &EntitlementGuard{license: entitlements, Count: count}
}

type entitlementRule struct {
	feature string // paid feature the route needs, if any
	limit   string // "tenants", "repositories" or "content", if any
}

// entitlementRuleFor maps a matched route (gin pattern) to what it needs.
func entitlementRuleFor(method, fullPath string) entitlementRule {
	p := strings.TrimPrefix(fullPath, apiPrefix)
	write := method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
	under := func(prefix string) bool { return p == prefix || strings.HasPrefix(p, prefix+"/") }

	switch {
	// Enterprise. The handler checks new targets of storage zones, because
	// taking one away needs no plan
	case under("/settings/replication") && write, p == "/platform/storage/nodes/:node_id/convert":
		return entitlementRule{feature: license.FeatureGeoReplication}

	// Licensed limits
	case p == "/tenants" && method == http.MethodPost:
		return entitlementRule{limit: "tenants"}
	case p == "/repositories" && method == http.MethodPost:
		return entitlementRule{limit: "repositories"}
	case p == "/artifacts/upload" && method == http.MethodPost,
		(p == "/helm/api/charts" || p == "/helm/:repo/api/charts") && method == http.MethodPost:
		return entitlementRule{limit: "content"}
	}
	return entitlementRule{}
}

func (g *EntitlementGuard) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		if g.license == nil {
			c.Next()
			return
		}
		rule := entitlementRuleFor(c.Request.Method, c.FullPath())
		if m, ok := g.Modules[ruleKey(c.Request.Method, c.FullPath())]; ok && m.Feature != "" {
			rule.feature = m.Feature
		}
		if rule.feature != "" && !g.featureAllowed(c, rule.feature) {
			return
		}
		if rule.limit != "" && !g.withinLimit(c, rule.limit) {
			return
		}
		c.Next()
	}
}

func (g *EntitlementGuard) featureAllowed(c *gin.Context, feature string) bool {
	result := g.license.CheckFeature(feature)
	if result.Allowed {
		return true
	}
	if result.NotInstalled {
		RefuseNotInstalled(c, feature)
		return false
	}
	// After expiry, features the license included stay readable
	capabilities := g.license.GetCapabilities()
	if capabilities.IsExpired && capabilities.AvailableFeatures[feature] && isReadOnlyRequest(c) {
		setReadOnlyHeaders(c, capabilities)
		return true
	}
	required := result.RequiredTier
	if required == "" {
		if tier, ok := license.MinimumTier(feature); ok {
			required = string(tier)
		}
	}
	slog.InfoContext(c.Request.Context(), "feature not licensed", "component", "license",
		"feature", feature, "reason", result.Reason, "license_tier", result.LicenseTier,
		"method", c.Request.Method, "route", c.FullPath())
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":         "feature_not_licensed",
		"message":       "This feature is not included in your SecureStor plan.",
		"feature_code":  feature,
		"reason":        result.Reason,
		"license_tier":  result.LicenseTier,
		"required_tier": required,
		"required_plan": license.PlanName(license.FeatureTier(required)),
	})
	return false
}

func (g *EntitlementGuard) withinLimit(c *gin.Context, resource string) bool {
	if resource == "content" {
		err := g.license.ContentWritesAllowed()
		if err == nil {
			return true
		}
		var limitErr *license.ErrLicenseLimit
		if errors.As(err, &limitErr) {
			g.refuseLimit(c, limitErr)
			return false
		}
		// Read-only is reported by EnforceExpiredReadOnly; repeat it here
		refuseReadOnly(c, errors.Is(err, license.ErrLicenseUnverified))
		return false
	}

	capabilities := g.license.GetCapabilities()
	var limit *int64
	switch resource {
	case "tenants":
		if capabilities.Limits.MaxTenants != nil {
			v := int64(*capabilities.Limits.MaxTenants)
			limit = &v
		}
	case "repositories":
		if capabilities.Limits.MaxRepositories != nil {
			v := int64(*capabilities.Limits.MaxRepositories)
			limit = &v
		}
	}
	if limit == nil || g.Count == nil {
		return true
	}
	used, err := g.Count(c.Request.Context(), resource)
	if err != nil {
		slog.WarnContext(c.Request.Context(), "license resource count failed, allowing request", "component", "license", "resource", resource, "error", err)
		return true // fail open: a counting error must not take the API down
	}
	if used >= *limit {
		g.refuseLimit(c, &license.ErrLicenseLimit{Resource: resource, Used: used, Limit: *limit})
		return false
	}
	return true
}

func (g *EntitlementGuard) refuseLimit(c *gin.Context, limitErr *license.ErrLicenseLimit) {
	slog.InfoContext(c.Request.Context(), "license limit reached", "component", "license",
		"resource", limitErr.Resource, "used", limitErr.Used, "limit", limitErr.Limit,
		"method", c.Request.Method, "route", c.FullPath())
	c.AbortWithStatusJSON(http.StatusPaymentRequired, gin.H{
		"error":    "license_limit_reached",
		"message":  limitErr.Error(),
		"resource": limitErr.Resource,
		"limit":    limitErr.Limit,
		"used":     limitErr.Used,
	})
}
