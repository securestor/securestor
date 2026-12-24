package handlers

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The handler layer should parse requests, call a service and write the
// response. These tests hold the line on what an architecture review found:
// raw SQL in handlers may only go down, and a 500 never carries err.Error().
//
// After moving queries out of a handler, lower the baseline with
//
//	go test ./internal/handlers -run TestHandlerLayer -update-layering-baseline

var updateLayeringBaseline = flag.Bool("update-layering-baseline", false, "rewrite testdata/handler_sql_baseline.json")

var handlerLayerDirs = []string{".", "../api"}

var sqlMethods = map[string]bool{
	"Query": true, "QueryRow": true, "Exec": true,
	"QueryContext": true, "QueryRowContext": true, "ExecContext": true,
	"Prepare": true, "PrepareContext": true,
}

// dbHandle matches receivers that are database handles (h.db, tx, s.DB),
// not gin's c.Query for URL parameters.
var dbHandle = regexp.MustCompile(`(?i)(^|\.)(db|tx|conn|database)$`)

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	}
	return ""
}

func handlerFiles(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	out := map[string]*ast.File{}
	for _, dir := range handlerLayerDirs {
		paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range paths {
			if strings.HasSuffix(p, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			out[filepath.ToSlash(filepath.Clean(p))] = f
		}
	}
	return out
}

func countSQL(f *ast.File) int {
	n := 0
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if ok && sqlMethods[sel.Sel.Name] && dbHandle.MatchString(exprString(sel.X)) {
			n++
		}
		return true
	})
	return n
}

func TestHandlerLayerRunsNoSQL(t *testing.T) {
	var found []string
	for path, f := range handlerFiles(t) {
		if n := countSQL(f); n > 0 {
			found = append(found, fmt.Sprintf("%s: %d SQL calls", path, n))
		}
	}
	sort.Strings(found)
	if len(found) > 0 {
		t.Errorf("handlers must not run SQL; put the query in internal/repository and call it with the request context:\n  %s",
			strings.Join(found, "\n  "))
	}
}

// leak500 matches a 500 response whose body carries the error text.
var leak500 = regexp.MustCompile(`(?s)\.(?:JSON|AbortWithStatusJSON|IndentedJSON|String)\(\s*(?:http\.StatusInternalServerError|500)\s*,[^;\n]*?(?:\.Error\(\)|%v|%s|%w)`)

func TestHandlerLayerNo500ErrorLeaks(t *testing.T) {
	for _, dir := range handlerLayerDirs {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, p := range paths {
			if strings.HasSuffix(p, "_test.go") {
				continue
			}
			src, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			text := string(src)
			for _, loc := range leak500.FindAllStringIndex(text, -1) {
				line := strings.Count(text[:loc[0]], "\n") + 1
				t.Errorf("%s:%d: a 500 response carries error text; use respondInternal(c, err, msg)", p, line)
			}
		}
	}
}

// TestHandlerLayerIsGin keeps the handler layer on one framework.
func TestHandlerLayerIsGin(t *testing.T) {
	for path, f := range handlerFiles(t) {
		for _, imp := range f.Imports {
			if strings.Contains(imp.Path.Value, "gorilla/mux") {
				t.Errorf("%s imports gorilla/mux; handlers are gin", path)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Type.Params == nil {
				return true
			}
			for _, p := range fn.Type.Params.List {
				if exprString(p.Type) == "http.ResponseWriter" {
					t.Errorf("%s: %s takes an http.ResponseWriter; write gin handlers", path, fn.Name.Name)
				}
			}
			return true
		})
	}
}
