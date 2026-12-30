package storage

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestArtifactDirStaysUnderRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "root")
	if got, want := artifactDir(root, "t", "r", "a/b"), filepath.Join(root, "t", "r", "a", "b"); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	for _, id := range []string{"../../../../x", "/../../../../x", "a/../../../../../x"} {
		if got := artifactDir(root, "t", "r", id); !strings.HasPrefix(got, root+"/") {
			t.Errorf("%q leaves the root: %s", id, got)
		}
	}
}
