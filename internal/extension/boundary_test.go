package extension

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const module = "github.com/securestor/securestor/"

// The open-source core must build without the paid code, so nothing in it may
// import ee/. The one exception, cmd/api/ee.go, is not published either. And
// paid features do not import each other: they meet in internal/extension.
func TestCoreDoesNotImportPaidCode(t *testing.T) {
	root := filepath.Join("..", "..")
	seen := 0
	for _, dir := range []string{"internal", "cmd", "k8s", "test", "ee"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				if dir == "ee" || dir == "k8s" || dir == "test" {
					return filepath.SkipDir // not in every checkout
				}
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			seen++
			for _, imp := range file.Imports {
				if why := forbidden(rel, strings.Trim(imp.Path.Value, `"`)); why != "" {
					t.Errorf("%s imports %s: %s", rel, imp.Path.Value, why)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Fatalf("looked at only %d files", seen)
	}
}

func forbidden(file, imported string) string {
	target, ours := strings.CutPrefix(imported, module)
	if !ours || (target != "ee" && !strings.HasPrefix(target, "ee/")) || file == "cmd/api/ee.go" {
		return ""
	}
	if !strings.HasPrefix(file, "ee/") {
		return "the open-source core must build without it"
	}
	from, inFeature := feature(file)
	to, _ := feature(target + "/")
	if inFeature && from != to {
		return "paid features do not import each other"
	}
	return ""
}

// feature returns the feature folder a path below ee/internal belongs to.
func feature(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "ee/internal/")
	name, _, _ := strings.Cut(rest, "/")
	return name, ok
}

func TestForbiddenImports(t *testing.T) {
	for _, c := range []struct {
		file, imported string
		bad            bool
	}{
		{"internal/api/server.go", module + "ee", true},
		{"cmd/api/main.go", module + "ee/internal/bundles", true},
		{"cmd/api/ee.go", module + "ee", false},
		{"internal/api/server.go", module + "internal/eetools", false},
		{"ee/modules.go", module + "ee/internal/bundles", false},
		{"ee/internal/cra/x.go", module + "ee/internal/bundles", true},
		{"ee/internal/bundles/x.go", module + "ee/internal/bundles/sub", false},
		{"ee/internal/bundles/x.go", module + "internal/license", false},
	} {
		if got := forbidden(c.file, c.imported); (got != "") != c.bad {
			t.Errorf("%s importing %s: %q", c.file, c.imported, got)
		}
	}
}
