// Package openapi publishes SecureStor's HTTP contract as an OpenAPI 3.1
// document.
//
// The document has two layers:
//
//   - A skeleton derived from the live gin route table (Build), so a route
//     can never be missing from the contract: every registered route is an
//     operation, part of a collapsed native package-manager entry, or on the
//     short skip list (metrics scrape, WebSocket upgrade, security.txt).
//   - A hand-written overlay (overlay.json, embedded) with detailed
//     request/response bodies and components.schemas for the core resources,
//     merged over the skeleton by method and path. Overlay operations whose
//     route is not registered are dropped and reported in
//     Document.Unmatched, so the contract never describes an endpoint the
//     server does not serve.
//
// Operations that only come from the skeleton carry
// "x-securestor-undocumented": true, so clients and reviewers can tell which
// response bodies are not modelled yet.
package openapi

import "encoding/json"

// OpenAPIVersion is the specification version of the produced document.
const OpenAPIVersion = "3.1.0"

// Info is what the caller supplies about the running service.
type Info struct {
	// Title defaults to "SecureStor API".
	Title string
	// Version is the API/build version shown in info.version (default "0.0.0-dev").
	Version string
	// Description is appended to the built-in description.
	Description string
	// ServerURL, when set, is published as the single server entry. Leave it
	// empty to let clients resolve paths against the URL they fetched the
	// document from.
	ServerURL string
}

// Document is an OpenAPI 3.1 document (only the parts SecureStor uses).
type Document struct {
	OpenAPI           string               `json:"openapi"`
	Info              InfoObject           `json:"info"`
	JSONSchemaDialect string               `json:"jsonSchemaDialect,omitempty"`
	Servers           []Server             `json:"servers,omitempty"`
	Tags              []Tag                `json:"tags,omitempty"`
	Paths             map[string]*PathItem `json:"paths"`
	Components        Components           `json:"components"`
	ExternalDocs      *ExternalDocs        `json:"externalDocs,omitempty"`

	// Unmatched lists overlay operations ("METHOD /path") whose route is not
	// registered; they are left out of the document. Not serialised.
	Unmatched []string `json:"-"`
}

// InfoObject is the OpenAPI info object.
type InfoObject struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Summary     string `json:"summary,omitempty"`
	Description string `json:"description,omitempty"`
}

// Server is an OpenAPI server object.
type Server struct {
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
}

// Tag groups operations.
type Tag struct {
	Name         string        `json:"name"`
	Description  string        `json:"description,omitempty"`
	ExternalDocs *ExternalDocs `json:"externalDocs,omitempty"`
}

// ExternalDocs links further documentation.
type ExternalDocs struct {
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
}

// PathItem holds the operations of one path template.
type PathItem struct {
	Summary     string      `json:"summary,omitempty"`
	Description string      `json:"description,omitempty"`
	Parameters  []Parameter `json:"parameters,omitempty"`
	Get         *Operation  `json:"get,omitempty"`
	Put         *Operation  `json:"put,omitempty"`
	Post        *Operation  `json:"post,omitempty"`
	Delete      *Operation  `json:"delete,omitempty"`
	Options     *Operation  `json:"options,omitempty"`
	Head        *Operation  `json:"head,omitempty"`
	Patch       *Operation  `json:"patch,omitempty"`
	Trace       *Operation  `json:"trace,omitempty"`
}

// methods lists the HTTP methods a path item can hold, in document order.
var methods = []string{"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"}

// slot returns the field holding the operation for method, or nil when
// OpenAPI has no field for it (CONNECT).
func (p *PathItem) slot(method string) **Operation {
	switch method {
	case "GET":
		return &p.Get
	case "PUT":
		return &p.Put
	case "POST":
		return &p.Post
	case "DELETE":
		return &p.Delete
	case "OPTIONS":
		return &p.Options
	case "HEAD":
		return &p.Head
	case "PATCH":
		return &p.Patch
	case "TRACE":
		return &p.Trace
	}
	return nil
}

// Operation returns the operation for method, or nil.
func (p *PathItem) Operation(method string) *Operation {
	if s := p.slot(method); s != nil {
		return *s
	}
	return nil
}

// SetOperation stores op under method; it reports false for methods OpenAPI
// cannot express.
func (p *PathItem) SetOperation(method string, op *Operation) bool {
	s := p.slot(method)
	if s == nil {
		return false
	}
	*s = op
	return true
}

// Operations calls fn for each operation of the item in document order.
func (p *PathItem) Operations(fn func(method string, op *Operation)) {
	for _, m := range methods {
		if op := p.Operation(m); op != nil {
			fn(m, op)
		}
	}
}

// SecurityRequirement maps a security scheme name to its scopes.
type SecurityRequirement map[string][]string

// Operation is an OpenAPI operation. Bodies and responses are kept as
// generic JSON values: they are written by hand in the overlay.
type Operation struct {
	Tags         []string       `json:"tags,omitempty"`
	Summary      string         `json:"summary,omitempty"`
	Description  string         `json:"description,omitempty"`
	ExternalDocs *ExternalDocs  `json:"externalDocs,omitempty"`
	OperationID  string         `json:"operationId,omitempty"`
	Parameters   []Parameter    `json:"parameters,omitempty"`
	RequestBody  any            `json:"requestBody,omitempty"`
	Responses    map[string]any `json:"responses,omitempty"`
	Deprecated   bool           `json:"deprecated,omitempty"`
	// Security nil means "not stated" (the skeleton's choice is kept when
	// merging); a pointer to an empty list means "no authentication".
	Security *[]SecurityRequirement `json:"security,omitempty"`

	// Methods lists every HTTP method a collapsed native-protocol entry
	// answers.
	Methods []string `json:"x-securestor-methods,omitempty"`
	// Undocumented marks operations known only from the route table.
	Undocumented bool `json:"x-securestor-undocumented,omitempty"`
}

// Parameter is an OpenAPI parameter object or a reference to one.
type Parameter struct {
	Ref         string         `json:"$ref,omitempty"`
	Name        string         `json:"name,omitempty"`
	In          string         `json:"in,omitempty"`
	Description string         `json:"description,omitempty"`
	Required    bool           `json:"required,omitempty"`
	Deprecated  bool           `json:"deprecated,omitempty"`
	Style       string         `json:"style,omitempty"`
	Explode     *bool          `json:"explode,omitempty"`
	Schema      map[string]any `json:"schema,omitempty"`
	Example     any            `json:"example,omitempty"`
	// Wildcard marks a catch-all path parameter whose value may contain "/".
	Wildcard bool `json:"x-securestor-wildcard,omitempty"`
}

// Components holds reusable objects.
type Components struct {
	Schemas         map[string]any       `json:"schemas,omitempty"`
	Responses       map[string]any       `json:"responses,omitempty"`
	Parameters      map[string]Parameter `json:"parameters,omitempty"`
	RequestBodies   map[string]any       `json:"requestBodies,omitempty"`
	Headers         map[string]any       `json:"headers,omitempty"`
	SecuritySchemes map[string]any       `json:"securitySchemes,omitempty"`
}

// JSON returns the indented JSON form of the document.
func (d *Document) JSON() ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}
