package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// These tests keep the composition root the way an architecture review left
// it: the server is built in per-domain stages (wire_*.go), no builder grows
// back into one long constructor, and the package keeps no mutable globals,
// so every dependency is passed in and two servers never share state.

const (
	maxNewServerLines = 120
	maxBuilderLines   = 220
)

func parsePackage(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		files[p] = f
	}
	return fset, files
}

func TestCompositionStaysSplit(t *testing.T) {
	fset, files := parsePackage(t)
	found := 0
	for path, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			name := fn.Name.Name
			limit := 0
			switch {
			case name == "NewServer":
				limit = maxNewServerLines
			case strings.HasPrefix(name, "wire"), name == "newRegistryService":
				limit = maxBuilderLines
			default:
				continue
			}
			found++
			lines := fset.Position(fn.End()).Line - fset.Position(fn.Pos()).Line + 1
			if lines > limit {
				t.Errorf("%s: %s is %d lines (limit %d); split it by domain", path, name, lines, limit)
			}
		}
	}
	if found < 6 {
		t.Fatalf("found %d composition functions; expected NewServer and the wire* stages", found)
	}
}

// TestNoMutableGlobals allows package-level variables only for values that
// never change after start: compiled patterns and sentinel errors.
func TestNoMutableGlobals(t *testing.T) {
	_, files := parsePackage(t)
	for path, f := range files {
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, sp := range g.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) && immutableInit(vs.Values[i]) {
						continue
					}
					t.Errorf("%s: package-level var %s; make it a Server field built in a wire_* stage", path, n.Name)
				}
			}
		}
	}
}

func immutableInit(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch pkg.Name + "." + sel.Sel.Name {
	case "regexp.MustCompile", "errors.New":
		return true
	}
	return false
}
