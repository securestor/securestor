package zones

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// opensStore finds code that gets hold of an object store, or of the main
// storage without the zones.
var opensStore = regexp.MustCompile(`storage\.NewObjectStore\(|ObjectStoreCheck\{|\.ObjectStore\(\)|\.Own\(\)|aws-sdk-go-v2/service/s3"|cloud\.google\.com/go/storage"|sdk/storage/azblob"`)

// mayOpenStores are the places that do, and why files of a confined
// repository do not leave through them.
var mayOpenStores = []string{
	"cmd/blobcopy/main.go",                           // leaves out confined repositories
	"internal/api/wire_admin.go",                     // health check, lists only
	"internal/api/wire_delivery.go",                  // shared proxy cache; the proxy asks Confined first
	"internal/api/wire_platform.go",                  // opens the main storage for the zones
	"internal/api/wire_registry.go",                  // uploads in progress while there are no zones
	"internal/handlers/platform_storage_handler.go",  // connection test, writes its own objects
	"internal/replicate/copies.go",                   // } the storage nodes, for repositories
	"internal/replicate/recall.go",                   // } that State.On allows
	"internal/replicate/replication.go",              // }
	"internal/service/replication_config_service.go", // connection test of a node
}

// A new way out for files must be a decision, not an accident.
func TestOnlyKnownCodeOpensStores(t *testing.T) {
	root := filepath.Join("..", "..")
	var found []string
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/storage/") || strings.HasPrefix(rel, "internal/zones/") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err == nil && opensStore.Match(src) {
				found = append(found, rel)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range found {
		if !slices.Contains(mayOpenStores, f) {
			t.Errorf("%s opens a store without the storage zones. Use storage.BlobStorage, which asks them; or make sure that no file of a confined repository can leave through it, and add it to the list", f)
		}
	}
	for _, f := range mayOpenStores {
		if !slices.Contains(found, f) {
			t.Errorf("%s does not open a store any more: take it off the list", f)
		}
	}
}
