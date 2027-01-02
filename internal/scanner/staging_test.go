package scanner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestBlintSkipsSourceFiles(t *testing.T) {
	s := &BlintScanner{blintPath: "/does/not/exist"}
	for name, content := range map[string]string{
		"java":    "public class Hello {}\n",
		"latin-1": "// caf\xe9\r\nclass A {}\r\n",
	} {
		res, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(content)), "generic")
		if err != nil || res.Metadata["skipped"] != true {
			t.Errorf("%s: res = %+v, err = %v", name, res, err)
		}
	}
	for name, content := range map[string]string{
		"ELF":  "\x7fELF\x02\x01\x01\x00",
		"zip":  "PK\x03\x04\x14\x00",
		"gzip": "\x1f\x8b\x08",
	} {
		if _, err := s.Scan(context.Background(), writeArtifactTemp(t, []byte(content)), "generic"); err == nil {
			t.Errorf("%s must reach Blint, not be skipped", name)
		}
	}
}

func TestStageNames(t *testing.T) {
	jar := []byte("PK\x03\x04rest")
	for _, tc := range []struct {
		tool, original, artifactType, want string
	}{
		{"syft", "log4j-core-2.14.1.jar", "maven", "log4j-core-2.14.1.jar"},
		{"syft", "", "maven", "artifact.jar"},
		{"syft", "../../etc/x y.jar", "maven", "x_y.jar"},
		{"blint", "My App.APK", "generic", "My_App.apk"},
		{"blint", "app.aab", "generic", "app.aab"},
		{"blint", "app.ipa", "generic", "app.ipa"},
		{"blint", "tool.exe", "generic", "artifact-1-1"},
	} {
		p := writeArtifactTemp(t, jar)
		var staged string
		var cleanup func()
		var err error
		if tc.tool == "syft" {
			staged, cleanup, err = stageForSyft(p, tc.original, tc.artifactType)
		} else {
			staged, cleanup, err = stageForBlint(p, tc.original)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := filepath.Base(staged); got != tc.want {
			t.Errorf("%s %q staged as %q, want %q", tc.tool, tc.original, got, tc.want)
		}
		if data, err := os.ReadFile(staged); err != nil || string(data) != string(jar) {
			t.Errorf("staged content = %q, %v", data, err)
		}
		cleanup()
		if entries, _ := os.ReadDir(filepath.Dir(p)); len(entries) != 1 {
			t.Errorf("staging left files behind: %v", entries)
		}
	}

	sbomPath := filepath.Join(t.TempDir(), "bom.json")
	if staged, _, err := stageForSyft(sbomPath, "x.jar", "maven"); err != nil || staged != sbomPath {
		t.Errorf("a generated SBOM must keep its name, got %q, %v", staged, err)
	}
}

// SCAN_SAMPLES names a directory of real packages, scanned under the pipeline's temp name.
func TestRealPackages(t *testing.T) {
	dir := os.Getenv("SCAN_SAMPLES")
	if dir == "" {
		t.Skip("set SCAN_SAMPLES to a directory of sample packages")
	}
	samples, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range samples {
		t.Run(e.Name(), func(t *testing.T) {
			t.Parallel()
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			p, meta := writeArtifactTemp(t, data), map[string]interface{}{"original_filename": e.Name()}
			if _, err := exec.LookPath("blint"); err == nil {
				res, err := NewBlintScanner().ScanWithMetadata(context.Background(), p, "generic", meta)
				if err != nil {
					t.Errorf("blint: %v", err)
				} else {
					t.Logf("blint: metadata=%v findings=%d", res.Metadata, len(res.Vulnerabilities))
				}
			}
			if NewSyftScanner().IsAvailable() {
				res, err := NewSyftScanner().ScanWithMetadata(context.Background(), p, "generic", meta)
				if err != nil {
					t.Fatalf("syft: %v", err)
				}
				t.Logf("syft/grype: %d findings %+v", len(res.Vulnerabilities), res.Summary)
			}
		})
	}
}

// A crate from crates.io keeps its file name, under which Syft finds nothing in it.
func TestStageCrateAsArchive(t *testing.T) {
	file := filepath.Join(t.TempDir(), "lib-1.0.0.crate")
	if err := os.WriteFile(file, []byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := stageForSyft(file, "", "cargo")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if lowerExt(staged) != ".tar.gz" {
		t.Errorf("staged as %s", filepath.Base(staged))
	}
}
