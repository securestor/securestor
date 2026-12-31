package extension

import (
	"errors"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/auth"
	"github.com/securestor/securestor/internal/license"
)

func handler(*gin.Context) {}

func paid(routes ...Route) Module {
	return Module{Name: "m", Feature: license.FeatureAirGapped, Routes: routes}
}

func policies(method string) Module {
	return Module{Name: "p", Feature: license.FeaturePolicyGates, Routes: []Route{{Method: method, Path: "/compliance/policies", Access: AccessSecurity, Handler: handler}}}
}

func TestValidateRefusesUnsafeModules(t *testing.T) {
	good := Route{Method: "GET", Path: "/enterprise/air-gapped/things", Access: AccessAdmin, Handler: handler}
	change := func(f func(*Route)) Route { r := good; f(&r); return r }
	cases := map[string]struct {
		modules []Module
		want    string // empty: valid
	}{
		"complete":            {[]Module{paid(good)}, ""},
		"free module":         {[]Module{{Name: "f", Routes: []Route{{Method: "GET", Path: "/free", Access: AccessRead, Handler: handler}}}}, ""},
		"no access stated":    {[]Module{paid(change(func(r *Route) { r.Access = 0 }))}, "does not say who may use it"},
		"unknown access":      {[]Module{paid(change(func(r *Route) { r.Access = AccessAdmin + 1 }))}, "does not say who may use it"},
		"no handler":          {[]Module{paid(change(func(r *Route) { r.Handler = nil }))}, "no handler"},
		"bad method":          {[]Module{paid(change(func(r *Route) { r.Method = "FETCH" }))}, "not a valid route"},
		"same route twice":    {[]Module{paid(good, good)}, "belongs to both"},
		"same name twice":     {[]Module{paid(good), paid(change(func(r *Route) { r.Path += "/x" }))}, "name of its own"},
		"no routes":           {[]Module{paid()}, "no routes"},
		"changes only":        {[]Module{policies("POST"), {Name: "f", Routes: []Route{{Method: "GET", Path: "/compliance/policies", Access: AccessRead, Handler: handler}}}}, ""},
		"free change":         {[]Module{{Name: "f", Routes: []Route{{Method: "PUT", Path: "/compliance/policies/:id", Access: AccessRead, Handler: handler}}}}, "in the area of the paid feature"},
		"paid read":           {[]Module{policies("GET")}, "outside the paid area"},
		"unknown feature":     {[]Module{{Name: "m", Feature: "nope", Routes: []Route{good}}}, "not a paid feature"},
		"paid but outside":    {[]Module{paid(change(func(r *Route) { r.Path = "/enterprise/air-gapped-x" }))}, "outside the paid area"},
		"free in a paid area": {[]Module{{Name: "m", Routes: []Route{good}}}, "in the area of the paid feature"},
	}
	for name, c := range cases {
		err := Validate(c.modules)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestBuildStopsOnAModuleError(t *testing.T) {
	broken := errors.New("key file is unreadable")
	_, err := Build(Core{}, []Factory{func(Core) (Module, error) { return Module{Name: "m"}, broken }})
	if !errors.Is(err, broken) {
		t.Fatalf("got %v", err)
	}
}

func TestMissing(t *testing.T) {
	if got := Missing(nil); len(got) != len(PaidAreas()) {
		t.Fatalf("a build without modules misses every paid area: %v", got)
	}
	if got := Missing([]Module{paid()}); len(got) != len(PaidAreas())-1 {
		t.Fatalf("got %v", got)
	}
}

func TestValidateChecksProtocols(t *testing.T) {
	mount := func(gin.IRouter, ...gin.HandlerFunc) {}
	module := func(feature, prefix string, mount func(gin.IRouter, ...gin.HandlerFunc)) Module {
		return Module{Name: "m" + prefix, Feature: feature, Protocols: []Protocol{{Prefix: prefix, Mount: mount}},
			Routes: []Route{{Method: "GET", Path: "/admin/scim/tokens", Access: AccessAdmin, Handler: handler}}}
	}
	if err := Validate([]Module{module(license.FeatureSCIM, "/scim/v2", mount)}); err != nil {
		t.Error(err)
	}
	for why, m := range map[string]Module{
		"has no handlers":                    module(license.FeatureSCIM, "/scim/v2", nil),
		"is not a protocol of its paid":      module(license.FeatureSCIM, "/scim/v3", mount),
		"is in the area of the paid feature": module(license.FeatureAirGapped, "/scim/v2", mount),
	} {
		if err := Validate([]Module{m}); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("want %q, got %v", why, err)
		}
	}
}

type noProtocol struct{ auth.SSOProtocol }

func TestValidateChecksSignInProtocols(t *testing.T) {
	saml := func(name, providerType string, p auth.SSOProtocol) Module {
		return Module{Name: name, Feature: license.FeatureAirGapped, SignIn: &SignInProtocol{ProviderType: providerType, SSOProtocol: p},
			Routes: []Route{{Method: "GET", Path: "/enterprise/air-gapped/" + name, Access: AccessAdmin, Handler: handler}}}
	}
	if err := Validate([]Module{saml("a", "saml", noProtocol{}), saml("b", "ldap", noProtocol{})}); err != nil {
		t.Error(err)
	}
	for why, modules := range map[string][]Module{
		"is incomplete":   {saml("a", "saml", nil)},
		"belongs to both": {saml("a", "saml", noProtocol{}), saml("b", "saml", noProtocol{})},
	} {
		if err := Validate(modules); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("want %q, got %v", why, err)
		}
	}
}
