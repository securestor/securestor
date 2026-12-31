package openapi

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/securestor/securestor/internal/builds"
	"github.com/securestor/securestor/internal/ciauth"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/promotion"
	"github.com/securestor/securestor/internal/repoaccess"
	"github.com/securestor/securestor/internal/virtualrepo"
	"github.com/securestor/securestor/internal/zones"
)

func overlay(t *testing.T) *overlayFile {
	t.Helper()
	ov, err := loadOverlay(overlayJSON)
	if err != nil {
		t.Fatal(err)
	}
	return ov
}

// Every overlay path is a well-formed template and every operation states
// its path parameters, a summary, an operationId and responses.
func TestOverlayOperationsWellFormed(t *testing.T) {
	ov := overlay(t)
	if len(ov.Paths) == 0 {
		t.Fatal("overlay has no paths")
	}
	for path, item := range ov.Paths {
		if !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") || strings.ContainsAny(path, ":* ?#") {
			t.Errorf("%s: malformed path", path)
		}
		for _, seg := range strings.Split(path, "/")[1:] {
			if seg == "" {
				t.Errorf("%s: empty segment", path)
			}
			if strings.ContainsAny(seg, "{}") && !(strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && strings.Count(seg, "{") == 1) {
				t.Errorf("%s: parameter must fill a whole segment", path)
			}
		}
		want := templateParams(path)
		n := 0
		item.Operations(func(method string, op *Operation) {
			n++
			where := method + " " + path
			if op.OperationID == "" || op.Summary == "" || len(op.Responses) == 0 {
				t.Errorf("%s: needs operationId, summary and responses", where)
			}
			if op.Undocumented || len(op.Methods) > 0 {
				t.Errorf("%s: x-securestor-* fields are set by Build, not the overlay", where)
			}
			got := map[string]bool{}
			for _, p := range op.Parameters {
				rp, ok := resolveParam(p, ov.Components.Parameters)
				if !ok {
					t.Errorf("%s: unresolved parameter %q", where, p.Ref)
					continue
				}
				if rp.Name == "" || rp.In == "" {
					t.Errorf("%s: parameter without name or in: %+v", where, rp)
				}
				if rp.In == "path" {
					got[rp.Name] = true
					if !rp.Required {
						t.Errorf("%s: path parameter %s must be required", where, rp.Name)
					}
				}
			}
			for _, name := range want {
				if !got[name] {
					t.Errorf("%s: path parameter %q not declared", where, name)
				}
			}
			if len(got) != len(want) {
				t.Errorf("%s: declares path parameters %v, template has %v", where, got, want)
			}
			for code := range op.Responses {
				if code != "default" && (len(code) != 3 || !strings.ContainsAny(code[:1], "12345")) {
					t.Errorf("%s: bad response code %q", where, code)
				}
			}
		})
		if n == 0 {
			t.Errorf("%s: no operations", path)
		}
	}
}

// overlayRoutes turns the overlay's own paths into gin routes, standing in
// for the real route table (which needs a database to build).
func overlayRoutes(ov *overlayFile) []gin.RouteInfo {
	var routes []gin.RouteInfo
	for _, path := range sortedKeys(ov.Paths) {
		segs := strings.Split(path, "/")
		for i, s := range segs {
			if strings.HasPrefix(s, "{") {
				segs[i] = ":" + strings.Trim(s, "{}")
			}
		}
		ginPath := strings.Join(segs, "/")
		ov.Paths[path].Operations(func(method string, _ *Operation) {
			routes = append(routes, gin.RouteInfo{Method: method, Path: ginPath, Handler: "x.(*H).Handle-fm"})
		})
	}
	return routes
}

// With every overlay route registered, every overlay operation is published
// in full, refs resolve, and nothing is reported unmatched.
func TestOverlayFullyMerged(t *testing.T) {
	ov := overlay(t)
	doc := mustBuild(t, overlayRoutes(ov))
	if len(doc.Unmatched) > 0 {
		t.Errorf("unmatched: %v", doc.Unmatched)
	}
	count := 0
	for path, item := range ov.Paths {
		item.Operations(func(method string, want *Operation) {
			count++
			got := op(t, doc, method, path)
			if got.Undocumented || got.OperationID != want.OperationID {
				t.Errorf("%s %s not merged", method, path)
			}
			if len(got.Tags) == 0 || got.Security == nil {
				t.Errorf("%s %s: tags/security missing after merge", method, path)
			}
		})
	}
	t.Logf("overlay documents %d operations", count)
	if count < 50 {
		t.Errorf("overlay documents only %d operations", count)
	}
}

// Schemas documented from Go models must list exactly the struct's JSON
// fields: adding a field to the model without documenting it fails here.
// (Leaf packages only: importing internal/handlers would make this
// package's tests depend on the whole handler layer compiling.)
func TestOverlaySchemasMatchModels(t *testing.T) {
	modelTypes := map[string]any{
		"Repository":              models.Repository{},
		"RepositoryResponse":      models.RepositoryResponse{},
		"CreateRepositoryRequest": models.CreateRepositoryRequest{},
		"RepositoryStats":         models.RepositoryStats{},
		"Artifact":                models.Artifact{},
		"ComplianceAudit":         models.ComplianceAudit{},
		"VulnerabilitySummary":    models.Vulnerability{},
		"ArtifactIndexing":        models.ArtifactIndexing{},
		"UploadResponse":          models.DeployArtifactResponse{},
		"SecurityScan":            models.SecurityScan{},
		"ScanResults":             models.ScanResults{},
		"ScanSummary":             models.ScanSummary{},
		"PolicyDecision":          models.PolicyDecision{},
		"VulnerabilityResults":    models.VulnerabilityResults{},
		"VulnerabilityItem":       models.VulnerabilityItem{},
		"ScanConfig":              models.ScanConfig{},
		"RepositoryGrant":         repoaccess.Grant{},
		"GrantInput":              repoaccess.GrantInput{},
		"Group":                   repoaccess.Group{},
		"GroupMember":             repoaccess.GroupMember{},
		"GroupSettings":           repoaccess.GroupSettings{},
		"Build":                   builds.Build{},
		"BuildArtifact":           builds.Artifact{},
		"BuildTests":              builds.Tests{},
		"BuildInput":              builds.StartInput{},
		"CITrustPolicy":           ciauth.Policy{},
		"CITrustPolicyInput":      ciauth.PolicyInput{},
		"CIToken":                 ciauth.Result{},
		"VirtualRepositoryMember": virtualrepo.Member{},
		"Lifecycle":               promotion.Lifecycle{},
		"Stage":                   promotion.Stage{},
		"StageInput":              promotion.StageInput{},
		"LifecycleInput":          promotion.LifecycleInput{},
		"PromotionCheck":          promotion.Check{},
		"PromotionApproval":       promotion.Approval{},
		"Promotion":               promotion.Promotion{},
		"Project":                 promotion.Project{},
		"Team":                    promotion.Team{},
		"TeamInput":               promotion.TeamInput{},
		"PromotionInput":          promotion.RequestInput{},
		"PromotionCheckResult":    promotion.CheckResult{},
		"RollbackInput":           promotion.RollbackInput{},
		"StageView":               promotion.View{},
		"Board":                   promotion.Board{},
		"StorageZone":             zones.Choice{},
		"StorageZoneMove":         zones.Move{},
		"RepositoryZone":          zones.RepositoryZone{},
	}
	ov := overlay(t)
	for name, model := range modelTypes {
		schema, ok := ov.Components.Schemas[name].(map[string]any)
		if !ok {
			t.Errorf("schema %s missing", name)
			continue
		}
		props, _ := schema["properties"].(map[string]any)
		var documented []string
		for p := range props {
			documented = append(documented, p)
		}
		sort.Strings(documented)
		fields := jsonFields(reflect.TypeOf(model))
		if strings.Join(documented, ",") != strings.Join(fields, ",") {
			t.Errorf("schema %s properties differ from %T JSON fields\n  undocumented: %v\n  not in model: %v",
				name, model, minus(fields, documented), minus(documented, fields))
		}
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if _, ok := props[r.(string)]; !ok {
					t.Errorf("schema %s requires unknown property %v", name, r)
				}
			}
		}
	}
}

// jsonFields lists the JSON names encoding/json uses for t's fields.
func jsonFields(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				out = append(out, jsonFields(ft)...)
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func minus(a, b []string) []string {
	in := map[string]bool{}
	for _, s := range b {
		in[s] = true
	}
	var out []string
	for _, s := range a {
		if !in[s] {
			out = append(out, s)
		}
	}
	return out
}
