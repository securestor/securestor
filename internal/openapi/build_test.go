package openapi

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func rt(method, path string) gin.RouteInfo {
	return gin.RouteInfo{Method: method, Path: path, Handler: "github.com/x/handlers.(*H).Handle-fm"}
}

func rtH(method, path, handler string) gin.RouteInfo {
	return gin.RouteInfo{Method: method, Path: path, Handler: handler}
}

var anyMethods = []string{"GET", "POST", "PUT", "PATCH", "HEAD", "OPTIONS", "DELETE", "CONNECT", "TRACE"}

func syntheticRoutes() []gin.RouteInfo {
	routes := []gin.RouteInfo{
		// skipped
		rt("GET", "/metrics"),
		rt("GET", "/ws/updates"),
		rt("GET", "/.well-known/security.txt"),
		// auth
		rt("POST", "/api/auth/login"),
		rt("POST", "/api/auth/logout"),
		rt("GET", "/api/auth/me"),
		// repositories, with a parameter name differing from the overlay's
		rtH("GET", "/api/v1/repositories", "github.com/x/handlers.(*RepositoryHandler).ListRepositories-fm"),
		rt("POST", "/api/v1/repositories"),
		rt("GET", "/api/v1/repositories/:id"),
		rt("DELETE", "/api/v1/repositories/:id"),
		rt("GET", "/api/v1/repositories/:id/permissions"),
		rt("PUT", "/api/v1/repositories/:id/permissions"),
		rt("DELETE", "/api/v1/repositories/:id/permissions/:permissionId"),
		rt("GET", "/api/v1/repositories/:id/members"),
		rt("PUT", "/api/v1/repositories/:id/members"),
		// artifacts
		rt("GET", "/api/v1/artifacts"),
		rt("POST", "/api/v1/artifacts/upload"),
		rt("GET", "/api/v1/artifacts/:id"),
		rt("GET", "/api/v1/artifacts/:id/download"),
		rt("HEAD", "/api/v1/artifacts/:id/download"),
		rt("POST", "/api/v1/artifacts/:id/scan"),
		// HEAD without GET stays
		rt("HEAD", "/api/v1/only-head"),
		// undocumented routes
		rtH("GET", "/api/v1/security-tools/:id", "github.com/x/handlers.(*SecurityToolsHandler).GetToolById-fm"),
		rtH("GET", "/api/v1/scanning/:scanId", "github.com/x/handlers.(*S).GetScanByID-fm"),
		rtH("GET", "/api/v1/tenants/validate/:slug", "github.com/x/handlers.glob..func1"),
		rt("GET", "/api/v1/a-b"),
		rt("GET", "/api/v1/a_b"),
		rt("GET", "/api/v1/files/*filepath"),
		// SCIM
		rt("GET", "/scim/v2/Users"),
		rt("GET", "/scim/v2/Users/:id"),
		rt("GET", "/scim/v2/Schemas"),
		// native protocols
		rt("GET", "/maven/:repo/*path"),
		rt("HEAD", "/maven/:repo/*path"),
		rt("GET", "/helm/index.yaml"),
		rt("GET", "/helm/:repo/charts/:filename"),
		rt("POST", "/helm/:repo/api/charts"),
	}
	for _, m := range anyMethods {
		routes = append(routes, rt(m, "/v2/*path"), rt(m, "/npm/:repo/*path"), rt(m, "/pypi/:repo/*path"), rt(m, "/nuget/:repo/*path"), rt(m, "/go/:repo/*path"), rt(m, "/cargo/:repo/*path"), rt(m, "/apt/:repo/*path"), rt(m, "/rpm/:repo/*path"), rt(m, "/conan/:repo/*path"), rt(m, "/hf/:repo/*path"), rt(m, "/terraform/:repo/*path"))
	}
	return routes
}

func mustBuild(t *testing.T, routes []gin.RouteInfo) *Document {
	t.Helper()
	doc, err := Build(routes, Info{Version: "test"})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return doc
}

func op(t *testing.T, doc *Document, method, path string) *Operation {
	t.Helper()
	item := doc.Paths[path]
	if item == nil {
		t.Fatalf("path %s missing", path)
	}
	o := item.Operation(method)
	if o == nil {
		t.Fatalf("%s %s missing", method, path)
	}
	return o
}

func TestBuildConvertsAndDeclaresPathParameters(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())

	o := op(t, doc, "GET", "/api/v1/security-tools/{id}")
	if len(o.Parameters) != 1 || o.Parameters[0].Name != "id" || o.Parameters[0].In != "path" || !o.Parameters[0].Required {
		t.Fatalf("id parameter not declared: %+v", o.Parameters)
	}
	if o.Parameters[0].Schema["format"] != "uuid" {
		t.Errorf("id should be a uuid: %+v", o.Parameters[0].Schema)
	}
	if o.Summary != "Get tool by id" {
		t.Errorf("summary from handler name = %q", o.Summary)
	}
	if !o.Undocumented {
		t.Error("route-only operation should be marked undocumented")
	}

	scan := op(t, doc, "GET", "/api/v1/scanning/{scanId}")
	if p, ok := resolveParam(scan.Parameters[0], doc.Components.Parameters); !ok || p.Name != "scanId" || p.Schema["format"] != "uuid" {
		t.Errorf("scanId parameter = %+v", p)
	}
	if f := op(t, doc, "GET", "/api/v1/files/{filepath}").Parameters[0].Schema["format"]; f != nil {
		t.Errorf("wildcard must not be a uuid: %v", f)
	}
	slug := op(t, doc, "GET", "/api/v1/tenants/validate/{slug}")
	if _, ok := slug.Parameters[0].Schema["format"]; ok {
		t.Error("slug must not be a uuid")
	}
	if slug.Summary != "GET /api/v1/tenants/validate/{slug}" {
		t.Errorf("anonymous handler summary = %q", slug.Summary)
	}

	w := op(t, doc, "GET", "/api/v1/files/{filepath}").Parameters[0]
	if !w.Wildcard || w.Name != "filepath" || !strings.Contains(w.Description, "'/'") {
		t.Errorf("wildcard parameter = %+v", w)
	}
	for path := range doc.Paths {
		if strings.ContainsAny(path, ":*") {
			t.Errorf("gin syntax left in %s", path)
		}
	}
}

func TestBuildOperationIDsUnique(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	seen := map[string]string{}
	for path, item := range doc.Paths {
		item.Operations(func(m string, o *Operation) {
			if o.OperationID == "" {
				t.Errorf("%s %s: empty operationId", m, path)
			}
			if prev, dup := seen[o.OperationID]; dup {
				t.Errorf("operationId %s used by %s and %s %s", o.OperationID, prev, m, path)
			}
			seen[o.OperationID] = m + " " + path
		})
	}
	a, b := op(t, doc, "GET", "/api/v1/a-b").OperationID, op(t, doc, "GET", "/api/v1/a_b").OperationID
	if a == b || !strings.HasPrefix(a, "getAB") || !strings.HasPrefix(b, "getAB") {
		t.Errorf("colliding ids not disambiguated: %q %q", a, b)
	}
}

func TestBuildFoldsHeadIntoGet(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	item := doc.Paths["/api/v1/artifacts/{id}/download"]
	if item.Head != nil {
		t.Error("HEAD should be folded into GET")
	}
	if !strings.Contains(item.Get.Description, "HEAD") {
		t.Errorf("GET should mention HEAD: %q", item.Get.Description)
	}
	if doc.Paths["/api/v1/only-head"].Head == nil {
		t.Error("HEAD without GET must stay")
	}
}

func TestBuildCollapsesNativeProtocols(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	for _, p := range nativeProtocols {
		key := p.prefix + "{path}"
		item := doc.Paths[key]
		if item == nil || item.Get == nil {
			t.Fatalf("%s: no collapsed entry", key)
		}
		n := 0
		item.Operations(func(string, *Operation) { n++ })
		if n != 1 {
			t.Errorf("%s: %d operations, want 1", key, n)
		}
		if item.Get.Tags[0] != p.tag || item.Get.ExternalDocs == nil || len(item.Get.Methods) == 0 {
			t.Errorf("%s: %+v", key, item.Get)
		}
	}
	if got := doc.Paths["/v2/{path}"].Get.Methods; len(got) != len(anyMethods) {
		t.Errorf("docker methods = %v", got)
	}
	if got := doc.Paths["/maven/{path}"].Get.Methods; strings.Join(got, ",") != "GET,HEAD" {
		t.Errorf("maven methods = %v", got)
	}
	for path := range doc.Paths {
		for _, p := range nativeProtocols {
			if strings.HasPrefix(path, p.prefix) && path != p.prefix+"{path}" {
				t.Errorf("native route %s not collapsed", path)
			}
		}
	}
}

func TestBuildSkipsInternalRoutes(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	for _, p := range []string{"/metrics", "/ws/updates", "/.well-known/security.txt"} {
		if doc.Paths[p] != nil {
			t.Errorf("%s should be skipped", p)
		}
	}
	if !strings.Contains(doc.Info.Description, "/ws/updates") {
		t.Error("the WebSocket path should be described in info")
	}
}

// Every route is accounted for: an operation, a collapsed native entry, or
// skipped.
func TestBuildCoversEveryRoute(t *testing.T) {
	routes := syntheticRoutes()
	doc := mustBuild(t, routes)
	for _, r := range routes {
		if skipped(r.Path) || nativeFor(r.Path) != nil {
			continue
		}
		tmpl, _ := templatePath(r.Path)
		item := doc.Paths[tmpl]
		if item == nil {
			t.Errorf("%s %s missing", r.Method, r.Path)
			continue
		}
		if item.Operation(r.Method) == nil && !(r.Method == "HEAD" && item.Get != nil) {
			t.Errorf("%s %s missing", r.Method, r.Path)
		}
	}
}

func TestBuildSecurity(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	names := func(o *Operation) string {
		if o.Security == nil {
			return "<nil>"
		}
		var s []string
		for _, req := range *o.Security {
			for k := range req {
				s = append(s, k)
			}
		}
		return strings.Join(s, ",")
	}
	cases := map[string]string{
		"GET /api/v1/security-tools/{id}":     schemeBearer + "," + schemeSessionCookie,
		"GET /api/auth/me":                    schemeBearer + "," + schemeSessionCookie,
		"POST /api/auth/login":                "",
		"GET /api/v1/tenants/validate/{slug}": "",
		"GET /scim/v2/Users/{id}":             schemeSCIM,
		"GET /v2/{path}":                      schemeRegistryBasic + "," + schemeRegistryBearer,
	}
	for k, want := range cases {
		m, p, _ := strings.Cut(k, " ")
		if got := names(op(t, doc, m, p)); got != want {
			t.Errorf("%s security = %q, want %q", k, got, want)
		}
	}
	for name := range map[string]bool{schemeBearer: true, schemeSessionCookie: true, schemeRegistryBasic: true, schemeRegistryBearer: true, schemeSCIM: true} {
		if doc.Components.SecuritySchemes[name] == nil {
			t.Errorf("security scheme %s not defined", name)
		}
	}
	cookie := doc.Components.SecuritySchemes[schemeSessionCookie].(map[string]any)
	if cookie["name"] != "securestor_session" || cookie["in"] != "cookie" {
		t.Errorf("session cookie scheme = %v", cookie)
	}
}

func TestBuildMergesOverlay(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())

	login := op(t, doc, "POST", "/api/auth/login")
	if login.Undocumented || login.OperationID != "login" || login.RequestBody == nil || login.Responses["200"] == nil {
		t.Errorf("login not merged: %+v", login)
	}

	// The route names its parameter permissionId; the overlay's permission_id
	// is renamed to match, and the route's path key wins.
	if doc.Paths["/api/v1/repositories/{id}/permissions/{permission_id}"] != nil {
		t.Error("overlay path key should not be added beside the route's")
	}
	del := op(t, doc, "DELETE", "/api/v1/repositories/{id}/permissions/{permissionId}")
	if del.Undocumented || del.OperationID != "deleteRepositoryPermission" {
		t.Errorf("permission delete not merged: %+v", del)
	}

	// Security left unstated in the overlay comes from the skeleton.
	if me := op(t, doc, "GET", "/api/auth/me"); me.Security == nil || len(*me.Security) != 2 {
		t.Errorf("me security = %v", me.Security)
	}

	// Overlay operations without a route are reported, not published.
	unmatched := strings.Join(doc.Unmatched, "\n")
	for _, want := range []string{"GET /api/v1/groups", "POST /api/v1/admin/scim/tokens", "POST /scim/v2/Users"} {
		if !strings.Contains(unmatched, want) {
			t.Errorf("Unmatched lacks %s", want)
		}
	}
	if doc.Paths["/api/v1/groups"] != nil {
		t.Error("unregistered overlay path published")
	}
}

func TestBuildRefsResolveAndJSONRoundTrips(t *testing.T) {
	doc := mustBuild(t, syntheticRoutes())
	problems, err := checkRefs(doc)
	if err != nil || len(problems) > 0 {
		t.Fatalf("refs: %v %v", err, problems)
	}
	first, err := doc.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var back Document
	if err := json.Unmarshal(first, &back); err != nil {
		t.Fatal(err)
	}
	second, err := back.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("document does not round-trip through JSON")
	}
	var generic map[string]any
	if err := json.Unmarshal(first, &generic); err != nil {
		t.Fatal(err)
	}
	if generic["openapi"] != "3.1.0" {
		t.Errorf("openapi = %v", generic["openapi"])
	}
	// Deterministic output (the handler's ETag depends on it).
	again, _ := mustBuild(t, syntheticRoutes()).JSON()
	if !bytes.Equal(first, again) {
		t.Error("Build is not deterministic")
	}
}

func TestValidateCatchesProblems(t *testing.T) {
	doc := &Document{Paths: map[string]*PathItem{
		"/a/{id}": {Get: &Operation{OperationID: "x", Responses: map[string]any{"200": ref("responses", "Nope")}}},
		"/b":      {Get: &Operation{OperationID: "x", Responses: map[string]any{"200": map[string]any{"description": "ok"}}}},
	}}
	err := Validate(doc)
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{`"id" not declared`, `operationId "x"`, `$ref "#/components/responses/Nope"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestHandlerSummary(t *testing.T) {
	cases := map[string]string{
		"pkg/handlers.(*RepositoryHandler).ListRepositories-fm": "List repositories",
		"pkg/api.(*Server).handleValidateTenant-fm":             "Validate tenant",
		"pkg/api.(*HelmHandler).ginHandleGetIndex-fm":           "Get index",
		"pkg/handlers.(*S).GetScanByID-fm":                      "Get scan by ID",
		"pkg/handlers.(*S).RegisterRoutes.func1":                "",
		"pkg/handlers.glob..func1":                              "",
	}
	for in, want := range cases {
		if got := handlerSummary(in); got != want {
			t.Errorf("handlerSummary(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadOverlayIsStrict(t *testing.T) {
	_, err := loadOverlay([]byte(`{"paths": {"/x": {"get": {"summmary": "typo", "responses": {}}}}}`))
	if err == nil {
		t.Fatal("unknown operation field accepted")
	}
}
