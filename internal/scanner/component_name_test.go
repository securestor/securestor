package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// One scanner instance serves every tenant's scans, so a finding must carry the name of the
// file it was found in, never that of another scan running at the same time.
func TestTruffleHogConcurrentScansKeepTheirFileNames(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "trufflehog")
	script := "#!/bin/sh\n[ \"$1\" = --version ] && exit 0\nsleep 0.1\n" +
		`echo '{"DetectorName":"URI","SourceMetadata":{"Data":{"Filesystem":{"file":"/app/storage/temp/artifact-1-1","line":3}}}}'` + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	s := &TruffleHogScanner{trufflehogPath: bin}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		want, meta := fmt.Sprintf("app-%d.apk", i), map[string]interface{}{}
		if i == 0 {
			want = "Temporary Artifact File" // no name known: must not borrow another scan's
		} else {
			meta["original_filename"] = want
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.ScanWithMetadata(context.Background(), "/app/storage/temp/artifact-1-1", "generic", meta)
			if err != nil || len(res.Vulnerabilities) != 1 {
				t.Errorf("%s: res = %+v, err = %v", want, res, err)
				return
			}
			if v := res.Vulnerabilities[0]; v.Package != want || !strings.Contains(v.Description, want) {
				t.Errorf("finding of %s names %q: %s", want, v.Package, v.Description)
			}
		}()
	}
	wg.Wait()
}

func TestBlintComponent(t *testing.T) {
	const temp = "/app/storage/temp/artifact-1-1"
	for _, tc := range [][3]string{
		{temp, "lib.so", "lib.so"},
		{temp, "", "artifact-1-1"},
		{"app.aab!base~lib~arm64-v8a~libx.so", "app.aab", "app.aab!base~lib~arm64-v8a~libx.so"},
	} {
		if got := blintComponent(tc[0], temp, tc[1]); got != tc[2] {
			t.Errorf("blintComponent(%q, original %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
}
