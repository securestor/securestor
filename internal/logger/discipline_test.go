package logger

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests hold the logging rules for the whole module (see the package
// comment): log through slog with attributes, never print, and use no other
// logging library.

// cliDirs hold operator commands whose stdout is their product (tables,
// usage text, results), so fmt.Print is allowed there; logging is not.
var cliDirs = []string{
	"ee/cmd/license-tool", "cmd/load-test", "cmd/stress-test", "cmd/migrate", "cmd/migrate-db",
	"cmd/securestor-migrate", "cmd/blobcopy", "cmd/replicate-s3", "cmd/workflow-test", "cmd/api",
}

type goFile struct {
	rel  string
	fset *token.FileSet
	f    *ast.File
}

func moduleFiles(t *testing.T) []goFile {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var files []goFile
	for _, top := range []string{"internal", "cmd", "ee"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if top == "ee" && os.IsNotExist(err) {
					return nil // the open-source core
				}
				if d != nil && d.IsDir() && os.IsPermission(err) {
					return filepath.SkipDir
				}
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			files = append(files, goFile{rel: filepath.ToSlash(rel), fset: fset, f: f})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func imports(f *ast.File, path string) bool {
	for _, imp := range f.Imports {
		if strings.Trim(imp.Path.Value, `"`) == path && (imp.Name == nil || imp.Name.Name == filepath.Base(path)) {
			return true
		}
	}
	return false
}

func inDirs(rel string, dirs []string) bool {
	for _, d := range dirs {
		if strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// pkgCall reports a call pkg.Name(...) on an imported package identifier.
func pkgCall(n ast.Node, pkg string) (string, bool) {
	call, ok := n.(*ast.CallExpr)
	if !ok {
		return "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Name != pkg || id.Obj != nil {
		return "", false
	}
	return sel.Sel.Name, true
}

func isPrintName(name string) bool {
	for _, p := range []string{"Print", "Fatal", "Panic"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// TestNoUnstructuredLogging: no log.Printf/Fatal/Panic anywhere, and no
// fmt.Print outside the operator CLIs' output.
func TestNoUnstructuredLogging(t *testing.T) {
	for _, gf := range moduleFiles(t) {
		if strings.HasPrefix(gf.rel, "internal/logger/") {
			continue
		}
		usesLog, usesFmt := imports(gf.f, "log"), imports(gf.f, "fmt")
		cli := inDirs(gf.rel, cliDirs)
		ast.Inspect(gf.f, func(n ast.Node) bool {
			if name, ok := pkgCall(n, "log"); ok && usesLog && isPrintName(name) {
				t.Errorf("%s: log.%s; use slog (slog.InfoContext(ctx, msg, key, value, ...))", gf.fset.Position(n.Pos()), name)
			}
			if name, ok := pkgCall(n, "fmt"); ok && usesFmt && !cli && strings.HasPrefix(name, "Print") {
				t.Errorf("%s: fmt.%s writes unstructured output; use slog", gf.fset.Position(n.Pos()), name)
			}
			return true
		})
	}
}

// TestNoAdHocLoggers: *log.Logger values come from logger.Std, so their
// lines reach the pipeline. A logger writing to io.Discard is allowed.
func TestNoAdHocLoggers(t *testing.T) {
	for _, gf := range moduleFiles(t) {
		if strings.HasPrefix(gf.rel, "internal/logger/") || !imports(gf.f, "log") {
			continue
		}
		ast.Inspect(gf.f, func(n ast.Node) bool {
			name, ok := pkgCall(n, "log")
			if !ok || name != "New" {
				return true
			}
			if sel, ok := n.(*ast.CallExpr).Args[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "Discard" {
				return true
			}
			t.Errorf("%s: log.New bypasses the logging pipeline; use logger.Std(component)", gf.fset.Position(n.Pos()))
			return true
		})
	}
}

// TestNoLoggerPrintf: no Printf-style calls on logger values (s.logger.Printf,
// l.Println, ...): such lines carry no attributes and no request context.
func TestNoLoggerPrintf(t *testing.T) {
	for _, gf := range moduleFiles(t) {
		if strings.HasPrefix(gf.rel, "internal/logger/") {
			continue
		}
		ast.Inspect(gf.f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !isPrintName(sel.Sel.Name) {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && (id.Name == "fmt" || id.Name == "log") && id.Obj == nil {
				return true // package calls: TestNoUnstructuredLogging
			}
			if looksLikeLogger(sel.X) {
				t.Errorf("%s: %s on a logger value; use slog with attributes", gf.fset.Position(n.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// TestOneLoggingLibrary: log/slog only.
func TestOneLoggingLibrary(t *testing.T) {
	banned := []string{"github.com/sirupsen/logrus", "go.uber.org/zap", "github.com/rs/zerolog", "github.com/go-kit/log", "github.com/apex/log"}
	for _, gf := range moduleFiles(t) {
		for _, imp := range gf.f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			for _, b := range banned {
				if p == b || strings.HasPrefix(p, b+"/") {
					t.Errorf("%s imports %s; log with log/slog", gf.rel, p)
				}
			}
		}
	}
}

// looksLikeLogger: x.logger, logger, l, log-named receivers.
func looksLikeLogger(x ast.Expr) bool {
	var name string
	switch v := x.(type) {
	case *ast.Ident:
		name = v.Name
	case *ast.SelectorExpr:
		name = v.Sel.Name
	default:
		return false
	}
	n := strings.ToLower(name)
	return n == "l" || strings.Contains(n, "log")
}
