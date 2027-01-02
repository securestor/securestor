package openapi

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/extension"
)

//go:embed overlay.json
var overlayJSON []byte

// Security scheme names. Their definitions live in overlay.json; Build
// fails if a name used here is not defined there.
const (
	schemeBearer         = "bearerAuth"
	schemeSessionCookie  = "sessionCookie"
	schemeRegistryBasic  = "registryBasic"
	schemeRegistryBearer = "registryBearer"
	schemeSCIM           = "scimBearer"
)

// skipped reports routes that are deliberately not part of the contract:
// the Prometheus scrape endpoint (cluster-internal), the WebSocket upgrade
// (described in info.description; OpenAPI cannot model it), security.txt
// (RFC 9116, not an API) and the answer for paid features this build does not
// contain.
func skipped(path string) bool {
	return path == "/metrics" ||
		path == "/ws" || strings.HasPrefix(path, "/ws/") ||
		strings.HasPrefix(path, "/.well-known/") ||
		strings.HasSuffix(path, extension.NotInBuild)
}

// nativeProtocol is a package-manager wire protocol served beside the REST
// API. Its routes are wildcards over a protocol defined elsewhere, so the
// document carries one entry per protocol instead of one per method.
type nativeProtocol struct {
	prefix      string // route prefix, with trailing slash
	tag         string
	name        string
	layout      string // how clients address it
	description string
	docs        string
}

var nativeProtocols = []nativeProtocol{
	{
		prefix: "/v2/", tag: "native-docker", name: "Docker / OCI registry",
		layout:      "/v2/<repository>/<image>/{manifests,blobs,tags}/...",
		description: "Native Docker Registry HTTP API V2 / OCI Distribution API, used by docker, podman, crane, oras and Helm OCI. `docker login <host> -u <user> -p <key_id>:<secret>`.",
		docs:        "https://github.com/opencontainers/distribution-spec/blob/main/spec.md",
	},
	{
		prefix: "/npm/", tag: "native-npm", name: "npm registry",
		layout:      "/npm/<repository>/<package>[/-/<tarball>]",
		description: "Native npm registry API (packuments, tarballs, publish, dist-tags). `npm config set //<host>/npm/<repo>/:_authToken <key_id>:<secret>`.",
		docs:        "https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md",
	},
	{
		prefix: "/pypi/", tag: "native-pypi", name: "PyPI",
		layout:      "/pypi/<repository>/simple/<project>/ and /pypi/<repository>/ (upload)",
		description: "Native Python package index: Simple Repository API (PEP 503 / PEP 691) for pip and uv, and the legacy upload API used by twine (`-u __token__ -p <key_id>:<secret>`).",
		docs:        "https://packaging.python.org/en/latest/specifications/simple-repository-api/",
	},
	{
		prefix: "/maven/", tag: "native-maven", name: "Maven repository",
		layout:      "/maven/<repository>/<group path>/<artifact>/<version>/<file>",
		description: "Native Maven 2 repository layout (remote/proxy repositories), for Maven, Gradle and sbt.",
		docs:        "https://maven.apache.org/repository/layout.html",
	},
	{
		prefix: "/nuget/", tag: "native-nuget", name: "NuGet feed",
		layout:      "/nuget/<repository>/v3/index.json (service index), v3/flatcontainer/, v3/registration/, v3/search, api/v2/package (push)",
		description: "Native NuGet v3 feed for dotnet, nuget.exe, Visual Studio and Rider: service index, package base address, registrations, search and push/unlist. `dotnet nuget add source https://<host>/nuget/<repo>/v3/index.json -u ci -p <key_id>:<secret>`; push with `-k <key_id>:<secret>`.",
		docs:        "https://learn.microsoft.com/en-us/nuget/api/overview",
	},
	{
		prefix: "/go/", tag: "native-go", name: "Go module proxy",
		layout:      "/go/<repository>/<module>/@v/{list,<version>.info,<version>.mod,<version>.zip}, /go/<repository>/<module>/@latest",
		description: "Native GOPROXY protocol for the go command. `GOPROXY=https://ci:<key_id>%3A<secret>@<host>/go/<repo>,https://proxy.golang.org,direct`. Publish a module zip with `PUT /go/<repo>/<module>/@v/<version>.zip`.",
		docs:        "https://go.dev/ref/mod#goproxy-protocol",
	},
	{
		prefix: "/cargo/", tag: "native-cargo", name: "Cargo registry",
		layout:      "/cargo/<repository>/index/ (sparse index), /cargo/<repository>/api/v1/crates (publish, yank, search, download)",
		description: "Native Cargo registry for Rust crates. Configure `index = \"sparse+https://<host>/cargo/<repo>/index/\"` and use the API key `<key_id>:<secret>` as the token.",
		docs:        "https://doc.rust-lang.org/cargo/reference/registries.html",
	},
	{
		prefix: "/apt/", tag: "native-apt", name: "APT repository",
		layout:      "/apt/<repository>/key.asc, /apt/<repository>/dists/<suite>/InRelease (signed index), /apt/<repository>/pool/ (packages)",
		description: "Native APT repository for Debian and Ubuntu packages, with a signed index. Publish a package with `PUT /apt/<repo>/pool/<suite>/<component>/<file>.deb`. apt reads the API key from `/etc/apt/auth.conf.d/`: `machine <host>/apt/<repo> login ci password <key_id>:<secret>`.",
		docs:        "https://wiki.debian.org/DebianRepository/Format",
	},
	{
		prefix: "/rpm/", tag: "native-rpm", name: "RPM repository",
		layout:      "/rpm/<repository>/key.asc, /rpm/<repository>/<channel>/repodata/repomd.xml (signed index), /rpm/<repository>/<channel>/Packages/ (packages)",
		description: "Native repository of RPM packages for dnf and yum, with a signed index. Publish a package with `PUT /rpm/<repo>/<channel>/<file>.rpm`. In the `.repo` file, set `baseurl=https://<host>/rpm/<repo>/<channel>/`, `username=ci` and `password=<key_id>:<secret>`.",
		docs:        "https://dnf.readthedocs.io/en/latest/conf_ref.html",
	},
	{
		prefix: "/conan/", tag: "native-conan", name: "Conan registry",
		layout:      "/conan/<repository>/v2/conans/<name>/<version>/<user>/<channel>/revisions/ (recipes, packages and their files), /conan/<repository>/v2/conans/search",
		description: "Native Conan 2 registry for C and C++ packages. `conan remote add <name> https://<host>/conan/<repo>`, then `conan remote login <name> ci` with the API key `<key_id>:<secret>` as the password.",
		docs:        "https://docs.conan.io/2/",
	},
	{
		prefix: "/hf/", tag: "native-huggingface", name: "Hugging Face models and datasets",
		layout:      "/hf/<repository>/api/models/<name>/ (information, files, commits, branches and tags), /hf/<repository>/api/datasets/<name>/, /hf/<repository>/<name>/resolve/<revision>/<file>",
		description: "Private models and datasets for the `hf` command, `huggingface_hub`, `transformers` and `datasets`. Set `HF_ENDPOINT=https://<host>/hf/<repo>`, `HF_TOKEN=<key_id>:<secret>` and `HF_HUB_DISABLE_XET=1`, then `hf upload <name> <folder>` and `hf download <name>`.",
		docs:        "https://huggingface.co/docs/huggingface_hub/",
	},
	{
		prefix: "/terraform/", tag: "native-terraform", name: "Terraform module and provider registry",
		layout:      "/terraform/<repository>/<name>/<system>/versions, /terraform/<repository>/<name>/<system>/<version>/download, /terraform/<repository>/<name>/<system>/<version>.tar.gz (upload), /terraform/-/providers/<repository>/<type>/versions, /terraform/-/providers/<repository>/<type>/<version>/download/<os>/<arch>, /terraform/<repository>/terraform-provider-<type>_<version>_<os>_<arch>.zip (upload)",
		description: "Native registry of modules and providers for Terraform and OpenTofu. Use a module with `source = \"<host>/<repo>/<name>/<system>\"` and the API key `<key_id>:<secret>` as the token for the host. Publish with `PUT /terraform/<repo>/<name>/<system>/<version>.tar.gz`. Use a provider with `source = \"<host>/<repo>/<type>\"`, and publish it with `PUT /terraform/<repo>/terraform-provider-<type>_<version>_<os>_<arch>.zip`, one file for each platform. Clients find the registry through `/.well-known/terraform.json`.",
		docs:        "https://developer.hashicorp.com/terraform/internals/module-registry-protocol",
	},
	{
		prefix: "/helm/", tag: "native-helm", name: "Helm chart repository",
		layout:      "/helm/<repository>/index.yaml, /helm/<repository>/charts/<file>, /helm/<repository>/api/charts (upload)",
		description: "Native Helm chart repository (index.yaml and chart downloads) with a ChartMuseum-compatible upload API for helm-push. `helm repo add my https://<host>/helm/<repo> --username <user> --password <key_id>:<secret>`.",
		docs:        "https://helm.sh/docs/topics/chart_repository/",
	},
}

func nativeFor(path string) *nativeProtocol {
	for i := range nativeProtocols {
		p := &nativeProtocols[i]
		if path == strings.TrimSuffix(p.prefix, "/") || strings.HasPrefix(path, p.prefix) {
			return p
		}
	}
	return nil
}

// publicPaths are routes outside the authenticated groups (exact templates)
// and publicPrefixes whole public subtrees. Everything else under /api is
// authenticated. An overlay operation may state its own security instead.
var publicPaths = map[string]bool{
	"/api/auth/login":                true,
	"/api/auth/logout":               true,
	"/api/auth/password/forgot":      true,
	"/api/auth/password/reset/check": true,
	"/api/auth/password/reset":       true,
	"/api/auth/mfa/verify":           true,
	"/api/auth/mfa/enroll/start":     true,
	"/api/auth/mfa/enroll/confirm":   true,
	"/api/auth/invites/preview":      true,
	"/api/auth/invites/accept":       true,
	"/api/v1/health/live":            true,
	"/api/v1/health/ready":           true,
	"/api/v1/openapi.json":           true,
}

var publicPrefixes = []string{
	"/csaf/",
	"/api/notices/",
	"/api/v1/auth/sso/",
	"/api/v1/tenants/validate/",
	"/api/v1/tenants/resolve/",
}

func isPublic(tmpl string) bool {
	if publicPaths[tmpl] {
		return true
	}
	for _, p := range publicPrefixes {
		if strings.HasPrefix(tmpl, p) {
			return true
		}
	}
	return false
}

func security(reqs ...string) *[]SecurityRequirement {
	out := make([]SecurityRequirement, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, SecurityRequirement{r: {}})
	}
	return &out
}

func ref(kind, name string) map[string]any {
	return map[string]any{"$ref": "#/components/" + kind + "/" + name}
}

const undocumentedSuccess = "Success. The response body of this operation is not documented in detail yet."

// templatePath turns a gin path into an OpenAPI path template and its path
// parameters (":id" -> "{id}", "*path" -> "{path}").
func templatePath(ginPath string) (string, []Parameter) {
	segs := strings.Split(ginPath, "/")
	var params []Parameter
	for i, s := range segs {
		if len(s) < 2 || (s[0] != ':' && s[0] != '*') {
			continue
		}
		name := s[1:]
		segs[i] = "{" + name + "}"
		params = append(params, pathParam(name, s[0] == '*'))
	}
	return strings.Join(segs, "/"), params
}

func isUUIDName(name string) bool {
	return name == "id" || strings.HasSuffix(name, "_id") || (len(name) > 2 && strings.HasSuffix(name, "Id"))
}

func pathParam(name string, wildcard bool) Parameter {
	p := Parameter{Name: name, In: "path", Required: true, Schema: map[string]any{"type": "string"}}
	switch {
	case wildcard:
		p.Wildcard = true
		p.Description = "Rest of the URL path. It may contain '/' characters, which must be sent unescaped (OpenAPI path templates cannot express this; generated clients need a raw path here)."
	case isUUIDName(name):
		p.Schema["format"] = "uuid"
		p.Description = "Identifier (" + name + ")."
	default:
		p.Description = "The " + strings.ReplaceAll(name, "_", " ") + "."
	}
	return p
}

// templateParams lists the parameter names of a template in order.
func templateParams(tmpl string) []string {
	var names []string
	for _, s := range strings.Split(tmpl, "/") {
		if len(s) > 2 && s[0] == '{' && s[len(s)-1] == '}' {
			names = append(names, s[1:len(s)-1])
		}
	}
	return names
}

// normalise replaces parameter names so templates that differ only in
// parameter naming compare equal.
func normalise(tmpl string) string {
	segs := strings.Split(tmpl, "/")
	for i, s := range segs {
		if len(s) > 2 && s[0] == '{' && s[len(s)-1] == '}' {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

func tagFor(tmpl string) string {
	rest := ""
	switch {
	case strings.HasPrefix(tmpl, "/api/v1/"):
		rest = tmpl[len("/api/v1/"):]
	case strings.HasPrefix(tmpl, "/api/"):
		rest = tmpl[len("/api/"):]
	case strings.HasPrefix(tmpl, "/scim/"):
		return "scim"
	case strings.HasPrefix(tmpl, "/csaf/"):
		return "public-advisories"
	default:
		rest = strings.TrimPrefix(tmpl, "/")
	}
	first, _, _ := strings.Cut(rest, "/")
	if first == "" || strings.HasPrefix(first, "{") {
		return "default"
	}
	return first
}

func pascal(s string) string {
	var b strings.Builder
	up := true
	for _, r := range s {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			up = true
			continue
		}
		if up {
			b.WriteRune(unicode.ToUpper(r))
			up = false
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// operationID derives an identifier such as getRepositoriesByIdPermissions.
func operationID(method, tmpl string) string {
	rest := tmpl
	switch {
	case strings.HasPrefix(rest, "/api/v1/"):
		rest = rest[len("/api/v1"):]
	case strings.HasPrefix(rest, "/api/"):
		rest = rest[len("/api"):]
	}
	var b strings.Builder
	b.WriteString(strings.ToLower(method))
	for _, s := range strings.Split(rest, "/") {
		if s == "" {
			continue
		}
		if s[0] == '{' {
			b.WriteString("By")
			s = strings.Trim(s, "{}")
		}
		b.WriteString(pascal(s))
	}
	return b.String()
}

// handlerSummary turns a handler name such as
// ".../handlers.(*RepositoryHandler).ListRepositories-fm" into
// "List repositories". It returns "" for anonymous functions.
func handlerSummary(handler string) string {
	name := handler
	if i := strings.LastIndex(name, "."); i >= 0 {
		name = name[i+1:]
	}
	name = strings.TrimSuffix(name, "-fm")
	if name == "" || strings.HasPrefix(name, "func") {
		return ""
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return ""
		}
	}
	words := splitCamel(name)
	for len(words) > 1 && (strings.EqualFold(words[0], "gin") || strings.EqualFold(words[0], "handle")) {
		words = words[1:]
	}
	for i, w := range words {
		if len(w) > 1 && strings.ToUpper(w) == w {
			continue // acronym: ID, SSO, MFA
		}
		words[i] = strings.ToLower(w)
	}
	s := strings.Join(words, " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

func splitCamel(s string) []string {
	rs := []rune(s)
	var words []string
	start := 0
	for i := 1; i < len(rs); i++ {
		lowerToUpper := unicode.IsLower(rs[i-1]) && unicode.IsUpper(rs[i])
		digitBoundary := unicode.IsDigit(rs[i-1]) != unicode.IsDigit(rs[i])
		acronymEnd := unicode.IsUpper(rs[i-1]) && unicode.IsUpper(rs[i]) && i+1 < len(rs) && unicode.IsLower(rs[i+1])
		if lowerToUpper || acronymEnd || (digitBoundary && unicode.IsLetter(rs[i])) {
			words = append(words, string(rs[start:i]))
			start = i
		}
	}
	return append(words, string(rs[start:]))
}

type overlayFile struct {
	Tags       []Tag                `json:"tags"`
	Paths      map[string]*PathItem `json:"paths"`
	Components Components           `json:"components"`
}

// loadOverlay parses the overlay strictly (unknown keys in operations and
// parameters are errors, so a typo cannot silently drop documentation) and
// pushes path-level parameters down into each operation.
func loadOverlay(data []byte) (*overlayFile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var ov overlayFile
	if err := dec.Decode(&ov); err != nil {
		return nil, fmt.Errorf("overlay.json: %w", err)
	}
	for path, item := range ov.Paths {
		if item == nil {
			return nil, fmt.Errorf("overlay.json: path %s is empty", path)
		}
		shared := item.Parameters
		item.Parameters = nil
		item.Operations(func(_ string, op *Operation) {
			for _, p := range shared {
				if !hasParam(op.Parameters, p, ov.Components.Parameters) {
					op.Parameters = append(op.Parameters, p)
				}
			}
		})
	}
	return &ov, nil
}

// resolveParam follows a "#/components/parameters/..." reference.
func resolveParam(p Parameter, comps map[string]Parameter) (Parameter, bool) {
	if p.Ref == "" {
		return p, true
	}
	name, ok := strings.CutPrefix(p.Ref, "#/components/parameters/")
	if !ok {
		return p, false
	}
	r, ok := comps[name]
	return r, ok
}

func hasParam(list []Parameter, p Parameter, comps map[string]Parameter) bool {
	want, _ := resolveParam(p, comps)
	for _, q := range list {
		got, _ := resolveParam(q, comps)
		if got.Name == want.Name && got.In == want.In {
			return true
		}
	}
	return false
}

func defaultDescription(extra string) string {
	d := `SecureStor artifact repository API.

**Authentication.** Routes under /api/v1 and the signed-in /api/auth routes accept either
` + "`Authorization: Bearer <session JWT>`" + ` (from POST /api/auth/login) or the browser session
cookie ` + "`securestor_session`" + ` (HttpOnly, SameSite=Strict). Cookie-authenticated requests that change
state must also send ` + "`X-CSRF-Token`" + ` with the value of the ` + "`securestor_csrf`" + ` cookie.
API keys (` + "`<key_id>:<secret>`" + `) authenticate the native package-manager protocols (HTTP Basic
password or Bearer). SCIM 2.0 provisioning (/scim/v2) uses a SCIM bearer token created by a tenant admin.

**Errors.** Errors are JSON objects with an ` + "`error`" + ` string (see components.schemas.Error);
some carry extra fields such as ` + "`message`" + `, ` + "`code`" + ` or ` + "`retry_after`" + `. 5xx bodies never contain internal detail;
quote the ` + "`X-Request-ID`" + ` response header when reporting a problem.

**Rate limits.** Responses carry ` + "`RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset`" + `;
a 429 carries ` + "`Retry-After`" + ` (seconds).

**Tenancy.** Every resource belongs to the caller's tenant (taken from the session). A tenant may also be
named with the ` + "`X-Tenant-Slug`" + ` header or the host's subdomain; a mismatch with the session is refused.

**Real-time updates.** GET /ws/updates upgrades to a WebSocket that streams scan and artifact events. It
authenticates with ` + "`Authorization: Bearer`" + `, the WebSocket subprotocol ` + "`bearer.<token>`" + `, or the session cookie
(same-origin only). It is not modelled here because OpenAPI cannot describe WebSocket messages.

**Native protocols.** Docker/OCI (/v2/), npm (/npm/), PyPI (/pypi/), Maven (/maven/), NuGet (/nuget/), Go (/go/), Cargo (/cargo/), APT (/apt/), RPM (/rpm/), Conan (/conan/), Hugging Face (/hf/), Terraform (/terraform/) and Helm (/helm/) are
standard wire protocols; each appears once below with a link to its specification.

Operations marked ` + "`x-securestor-undocumented: true`" + ` are known from the route table; their bodies are
not modelled in detail yet.`
	if extra != "" {
		d += "\n\n" + extra
	}
	return d
}

// Build turns the gin route table into an OpenAPI document and merges the
// embedded overlay over it.
func Build(routes []gin.RouteInfo, info Info) (*Document, error) {
	return build(routes, info, overlayJSON)
}

func build(routes []gin.RouteInfo, info Info, overlay []byte) (*Document, error) {
	ov, err := loadOverlay(overlay)
	if err != nil {
		return nil, err
	}
	if info.Title == "" {
		info.Title = "SecureStor API"
	}
	if info.Version == "" {
		info.Version = "0.0.0-dev"
	}
	doc := &Document{
		OpenAPI:           OpenAPIVersion,
		JSONSchemaDialect: "https://spec.openapis.org/oas/3.1/dialect/base",
		Info: InfoObject{
			Title:       info.Title,
			Version:     info.Version,
			Summary:     "Secure artifact repository: repositories, artifacts, scanning, policy, compliance and provisioning.",
			Description: defaultDescription(info.Description),
		},
		Paths:      map[string]*PathItem{},
		Components: ov.Components,
	}
	if info.ServerURL != "" {
		doc.Servers = []Server{{URL: info.ServerURL}}
	}

	sorted := append([]gin.RouteInfo(nil), routes...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		return sorted[i].Method < sorted[j].Method
	})

	// Which templates answer GET, so HEAD can fold into it.
	hasGet := map[string]bool{}
	for _, r := range sorted {
		if r.Method == "GET" && !skipped(r.Path) && nativeFor(r.Path) == nil {
			t, _ := templatePath(r.Path)
			hasGet[t] = true
		}
	}

	native := map[string]map[string]bool{} // prefix -> methods
	foldedHead := map[string]bool{}
	for _, r := range sorted {
		if skipped(r.Path) {
			continue
		}
		if p := nativeFor(r.Path); p != nil {
			if native[p.prefix] == nil {
				native[p.prefix] = map[string]bool{}
			}
			native[p.prefix][r.Method] = true
			continue
		}
		tmpl, params := templatePath(r.Path)
		if r.Method == "HEAD" && hasGet[tmpl] {
			foldedHead[tmpl] = true
			continue
		}
		item := doc.Paths[tmpl]
		if item == nil {
			item = &PathItem{}
			doc.Paths[tmpl] = item
		}
		if item.Operation(r.Method) != nil {
			continue // registered twice (same route on two groups)
		}
		op := &Operation{
			Tags:         []string{tagFor(tmpl)},
			Summary:      handlerSummary(r.Handler),
			Parameters:   params,
			Undocumented: true,
		}
		if op.Summary == "" {
			op.Summary = r.Method + " " + tmpl
		}
		switch {
		case strings.HasPrefix(tmpl, "/scim/"):
			op.Security = security(schemeSCIM)
			op.Responses = map[string]any{"2XX": map[string]any{"description": undocumentedSuccess}, "401": ref("responses", "Unauthorized")}
		case isPublic(tmpl):
			op.Security = &[]SecurityRequirement{}
			op.Responses = map[string]any{
				"2XX": map[string]any{"description": undocumentedSuccess},
				"429": ref("responses", "TooManyRequests"),
				"500": ref("responses", "InternalError"),
			}
		default:
			op.Security = security(schemeBearer, schemeSessionCookie)
			op.Responses = map[string]any{
				"2XX": map[string]any{"description": undocumentedSuccess},
				"401": ref("responses", "Unauthorized"),
				"403": ref("responses", "Forbidden"),
				"429": ref("responses", "TooManyRequests"),
				"500": ref("responses", "InternalError"),
			}
		}
		if !item.SetOperation(r.Method, op) {
			return nil, fmt.Errorf("route %s %s: method not expressible in OpenAPI", r.Method, r.Path)
		}
	}
	for tmpl := range foldedHead {
		if op := doc.Paths[tmpl].Operation("GET"); op != nil {
			op.Description = joinText(op.Description, "Also answers HEAD (headers only, no body).")
		}
	}

	nativeTags := map[string]string{}
	for _, p := range nativeProtocols {
		ms := native[p.prefix]
		if len(ms) == 0 {
			continue
		}
		var list []string
		for m := range ms {
			list = append(list, m)
		}
		sort.Strings(list)
		tmpl := p.prefix + "{path}"
		param := pathParam("path", true)
		param.Description = "Protocol path, laid out as " + p.layout + ". " + param.Description
		doc.Paths[tmpl] = &PathItem{Get: &Operation{
			Tags:         []string{p.tag},
			Summary:      "Native " + p.name + " API",
			Description:  p.description + "\n\nThis entry stands for every request under " + p.prefix + " (methods: " + strings.Join(list, ", ") + "). The wire format is defined by the protocol specification, not by this document. Credentials: HTTP Basic (username and password, or any username with an API key `<key_id>:<secret>` as the password) or Bearer (API key or session token).",
			ExternalDocs: &ExternalDocs{URL: p.docs, Description: p.name + " specification"},
			OperationID:  "native" + pascal(strings.TrimPrefix(p.tag, "native-")),
			Parameters:   []Parameter{param},
			Security:     security(schemeRegistryBasic, schemeRegistryBearer),
			Methods:      list,
			Responses: map[string]any{
				"2XX": map[string]any{"description": "As defined by the protocol."},
				"401": map[string]any{"description": "Credentials missing or wrong; the response carries a WWW-Authenticate challenge."},
			},
		}}
		nativeTags[p.tag] = p.description
	}

	if err := mergeOverlay(doc, ov); err != nil {
		return nil, err
	}
	assignOperationIDs(doc)
	doc.Tags = collectTags(doc, ov.Tags, nativeTags)
	if err := Validate(doc); err != nil {
		return nil, err
	}
	return doc, nil
}

func joinText(a, b string) string {
	if a == "" {
		return b
	}
	return a + "\n\n" + b
}

// mergeOverlay replaces skeleton operations with the overlay's detailed
// ones, matching by method and path template (parameter names may differ:
// the route's names win). Overlay operations without a route are recorded
// in doc.Unmatched.
func mergeOverlay(doc *Document, ov *overlayFile) error {
	byShape := map[string]string{}
	for tmpl := range doc.Paths {
		byShape[normalise(tmpl)] = tmpl
	}
	ovPaths := make([]string, 0, len(ov.Paths))
	for p := range ov.Paths {
		ovPaths = append(ovPaths, p)
	}
	sort.Strings(ovPaths)
	for _, ovPath := range ovPaths {
		var err error
		ov.Paths[ovPath].Operations(func(method string, op *Operation) {
			if err != nil {
				return
			}
			real, ok := byShape[normalise(ovPath)]
			var skel *Operation
			if ok {
				skel = doc.Paths[real].Operation(method)
			}
			if skel == nil {
				doc.Unmatched = append(doc.Unmatched, method+" "+ovPath)
				return
			}
			err = mergeOperation(skel, op, ovPath, real, doc.Components.Parameters)
			if err == nil {
				doc.Paths[real].SetOperation(method, op)
			}
		})
		if err != nil {
			return fmt.Errorf("overlay %s: %w", ovPath, err)
		}
	}
	return nil
}

func mergeOperation(skel, op *Operation, ovPath, real string, comps map[string]Parameter) error {
	if len(op.Tags) == 0 {
		op.Tags = skel.Tags
	}
	if op.Security == nil {
		op.Security = skel.Security
	}
	if op.Summary == "" {
		op.Summary = skel.Summary
	}
	if op.Responses == nil {
		op.Responses = skel.Responses
	}
	op.Undocumented = false
	if skel.Description != "" && !strings.Contains(op.Description, skel.Description) {
		op.Description = joinText(op.Description, skel.Description)
	}

	// Rename path parameters to the route's names, by position.
	ovNames, realNames := templateParams(ovPath), templateParams(real)
	rename := map[string]string{}
	for i := range ovNames {
		if i < len(realNames) && ovNames[i] != realNames[i] {
			rename[ovNames[i]] = realNames[i]
		}
	}
	for i, p := range op.Parameters {
		rp, ok := resolveParam(p, comps)
		if !ok {
			return fmt.Errorf("unresolved parameter reference %q", p.Ref)
		}
		if rp.In == "path" {
			if to, ok := rename[rp.Name]; ok {
				rp.Name = to
				op.Parameters[i] = rp
			}
		}
	}
	// Declare any path parameter the overlay left out.
	for _, sp := range skel.Parameters {
		if sp.In == "path" && !hasParam(op.Parameters, sp, comps) {
			op.Parameters = append(op.Parameters, sp)
		}
	}
	return nil
}

func assignOperationIDs(doc *Document) {
	used := map[string]bool{}
	for _, item := range doc.Paths {
		item.Operations(func(_ string, op *Operation) {
			if op.OperationID != "" {
				used[op.OperationID] = true
			}
		})
	}
	for _, tmpl := range sortedKeys(doc.Paths) {
		doc.Paths[tmpl].Operations(func(method string, op *Operation) {
			if op.OperationID != "" {
				return
			}
			base := operationID(method, tmpl)
			id := base
			for n := 2; used[id]; n++ {
				id = fmt.Sprintf("%s%d", base, n)
			}
			used[id] = true
			op.OperationID = id
		})
	}
}

func collectTags(doc *Document, declared []Tag, native map[string]string) []Tag {
	known := map[string]Tag{}
	for _, t := range declared {
		known[t.Name] = t
	}
	used := map[string]bool{}
	for _, item := range doc.Paths {
		item.Operations(func(_ string, op *Operation) {
			for _, t := range op.Tags {
				used[t] = true
			}
		})
	}
	var out []Tag
	for name := range used {
		t, ok := known[name]
		switch {
		case ok:
		case native[name] != "":
			t = Tag{Name: name, Description: native[name]}
		case name == "auth":
			t = Tag{Name: name, Description: "Sign-in, sessions and two-step verification."}
		default:
			t = Tag{Name: name, Description: "Endpoints under /api/v1/" + name + "."}
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Validate checks the invariants a client generator relies on: unique
// operationIds, every path parameter declared exactly as in the template,
// and every $ref resolving inside the document.
func Validate(doc *Document) error {
	var problems []string
	ids := map[string]string{}
	for _, tmpl := range sortedKeys(doc.Paths) {
		want := map[string]bool{}
		for _, n := range templateParams(tmpl) {
			want[n] = true
		}
		doc.Paths[tmpl].Operations(func(method string, op *Operation) {
			where := method + " " + tmpl
			if op.OperationID == "" {
				problems = append(problems, where+": no operationId")
			} else if prev, dup := ids[op.OperationID]; dup {
				problems = append(problems, fmt.Sprintf("%s: operationId %q also used by %s", where, op.OperationID, prev))
			} else {
				ids[op.OperationID] = where
			}
			if len(op.Responses) == 0 {
				problems = append(problems, where+": no responses")
			}
			got := map[string]bool{}
			for _, p := range op.Parameters {
				rp, ok := resolveParam(p, doc.Components.Parameters)
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: unresolved parameter %q", where, p.Ref))
					continue
				}
				if rp.In != "path" {
					continue
				}
				if !want[rp.Name] {
					problems = append(problems, fmt.Sprintf("%s: path parameter %q not in the template", where, rp.Name))
				}
				if !rp.Required {
					problems = append(problems, fmt.Sprintf("%s: path parameter %q must be required", where, rp.Name))
				}
				got[rp.Name] = true
			}
			for n := range want {
				if !got[n] {
					problems = append(problems, fmt.Sprintf("%s: path parameter %q not declared", where, n))
				}
			}
		})
	}
	if refProblems, err := checkRefs(doc); err != nil {
		problems = append(problems, err.Error())
	} else {
		problems = append(problems, refProblems...)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("invalid OpenAPI document:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// checkRefs resolves every "$ref" in the serialised document.
func checkRefs(doc *Document) ([]string, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("unmarshal: %w", err)
	}
	var problems []string
	var walk func(v any, at string)
	walk = func(v any, at string) {
		switch t := v.(type) {
		case map[string]any:
			if r, ok := t["$ref"].(string); ok {
				if _, err := pointer(root, r); err != nil {
					problems = append(problems, fmt.Sprintf("%s: $ref %q: %v", at, r, err))
				}
			}
			for k, c := range t {
				walk(c, at+"/"+k)
			}
		case []any:
			for i, c := range t {
				walk(c, fmt.Sprintf("%s/%d", at, i))
			}
		}
	}
	walk(root, "#")
	sort.Strings(problems)
	return problems, nil
}

// pointer resolves a local JSON pointer reference ("#/a/b").
func pointer(root any, ref string) (any, error) {
	path, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil, fmt.Errorf("only local references are allowed")
	}
	cur := root
	for _, tok := range strings.Split(path, "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%q is not an object", tok)
		}
		if cur, ok = m[tok]; !ok {
			return nil, fmt.Errorf("%q not found", tok)
		}
	}
	return cur, nil
}
