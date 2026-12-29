package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/deb/debtest"
	"github.com/securestor/securestor/internal/rpm/rpmtest"
)

// The npm packages in a Debian or RPM package have no lock file, and Syft lists them in a folder
// only when told to. "Syft" passes its arguments on, and "Grype" reports lodash twice for the
// option, as it does when the package is in a lock file as well.
func TestNPMPackagesInSystemPackages(t *testing.T) {
	bin := t.TempDir()
	match := `{"vulnerability":{"id":"CVE-2019-10744","severity":"Critical"},"artifact":{"name":"lodash","version":"4.17.4"}}`
	for name, script := range map[string]string{
		"syft":  "#!/bin/sh\necho \"$@\"\n",
		"grype": "#!/bin/sh\n[ \"$1\" = version ] && exit\ngrep -q -e '--select-catalogers +javascript-package-cataloger' \"${1#sbom:}\" || { echo '{\"matches\":[]}'; exit; }\necho '{\"matches\":[" + match + "," + match + "]}'\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := grypeDB
	t.Cleanup(func() { grypeDB = old })
	UseGrypeDB(GrypeDBState{Ready: true, Built: time.Now()})
	s := &SyftScanner{syftPath: filepath.Join(bin, "syft"), grypePath: filepath.Join(bin, "grype")}
	const file = "usr/share/app/node_modules/lodash/package.json"
	const data = `{"name":"lodash","version":"4.17.4"}`
	for _, c := range []struct {
		name, typ string
		data      []byte
		found     int
	}{
		{"app_1.0_all.deb", "apt", debtest.Build(debtest.Control("app", "1.0", "all"), map[string]string{"./" + file: data}, "gz"), 1},
		{"app-1.0-1.noarch.rpm", "rpm", rpmtest.Build("app", "1.0", "1", "noarch", map[string]string{"/" + file: data}, "gzip", nil), 1},
		{"app_1.0_all.deb", "generic", debtest.Build(debtest.Control("app", "1.0", "all"), map[string]string{"./" + file: data}, "gz"), 1},
		{"sources.zip", "generic", zipWith(t, map[string][]byte{file: []byte(data)}), 0}, // source code: only lock files
	} {
		res, err := s.ScanWithMetadata(context.Background(), writeArtifactTemp(t, c.data), c.typ, map[string]interface{}{"original_filename": c.name})
		if err != nil {
			t.Fatal(c.name, err)
		}
		if len(res.Vulnerabilities) != c.found {
			t.Errorf("%s (%s): %d findings, want %d", c.name, c.typ, len(res.Vulnerabilities), c.found)
		}
	}
}
