package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/extension"
	"github.com/securestor/securestor/internal/license"
)

// ModuleRules is what modules (internal/extension) state about their own
// routes, by method and gin pattern. AccessGuard and EntitlementGuard apply it
// next to their own tables, which cover the core's routes.
type ModuleRules map[string]ModuleRule

// ModuleRule is the rule of one route.
type ModuleRule struct {
	Access  extension.Access // 0: the usual rule for an unlisted route
	Feature string           // paid feature; empty: free
}

func ruleKey(method, fullPath string) string { return method + " " + fullPath }

// NewModuleRules collects the rules of modules and, for paid areas no module
// serves in this build, the rule that they need the plan.
func NewModuleRules(modules []extension.Module) ModuleRules {
	rules := ModuleRules{}
	for _, m := range modules {
		for _, r := range m.Routes {
			rule := ModuleRule{Access: r.Access, Feature: m.Feature}
			if r.WithoutPlan {
				rule.Feature = ""
			}
			rules[ruleKey(r.Method, apiPrefix+r.Path)] = rule
		}
	}
	for _, a := range extension.Missing(modules) {
		if a.Protocol {
			continue // not under /api/v1
		}
		for _, e := range a.Endpoints() {
			rules[ruleKey(e.Method, apiPrefix+e.Path)] = ModuleRule{Feature: a.Feature}
		}
	}
	return rules
}

// MountModules registers the modules' routes on api (/api/v1) and their
// protocols on root, and an answer for the paid areas this build does not
// contain. limit is the per-user rate limit, for the protocols.
func MountModules(root gin.IRouter, api *gin.RouterGroup, limit gin.HandlerFunc, modules []extension.Module) {
	for _, m := range modules {
		for _, r := range m.Routes {
			api.Handle(r.Method, r.Path, r.Handler)
		}
		if m.Protocol != nil {
			m.Protocol.Mount(root.Group(m.Protocol.Prefix), limit)
		}
	}
	for _, a := range extension.Missing(modules) {
		if a.Protocol {
			root.Any(a.Prefix+extension.NotInBuild, refuseProtocol)
			continue
		}
		refuse := func(c *gin.Context) { RefuseNotInstalled(c, a.Feature) }
		for _, e := range a.Endpoints() {
			api.Handle(e.Method, e.Path, refuse)
		}
	}
}

// RefuseNotInstalled answers for a feature the license includes but this build
// does not contain (a Community image with a paid license).
func RefuseNotInstalled(c *gin.Context, feature string) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":        "feature_not_installed",
		"message":      "Your plan includes this feature, but this SecureStor image does not contain it. Switch to the Enterprise image to use it.",
		"feature_code": feature,
		"reason":       license.ReasonNotInstalled,
	})
}

// refuseProtocol answers for a protocol this build does not contain. Nobody has
// signed in, so it does not say what the plan includes.
func refuseProtocol(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":   "feature_not_installed",
		"message": "This SecureStor image does not contain this feature. It needs the Enterprise image and a plan that includes it.",
	})
}

// levels maps what a module states to AccessGuard's levels.
var levels = map[extension.Access]accessLevel{
	extension.AccessRead:         levelRead,
	extension.AccessContribute:   levelContribute,
	extension.AccessRepositories: levelRepoAdmin,
	extension.AccessSecurity:     levelSecurity,
	extension.AccessAudit:        levelAudit,
	extension.AccessAdmin:        levelAdmin,
}

// level returns the level a module states for a route.
func (r ModuleRules) level(method, fullPath string) (accessLevel, bool) {
	rule, ok := r[ruleKey(method, fullPath)]
	if !ok || rule.Access == 0 {
		return 0, false
	}
	l, ok := levels[rule.Access]
	if !ok {
		return levelAdmin, true
	}
	return l, true
}
