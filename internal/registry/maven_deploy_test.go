package registry

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/models"
	"github.com/securestor/securestor/internal/repository"
)

func (f *fixture) mavenPut(path string, content []byte, status int) string {
	f.t.Helper()
	return f.expect(f.do(http.MethodPut, "/maven/"+path, "key-a:rw", bytes.NewReader(content)), status).Body.String()
}

func sha1Hex(b []byte) string { s := sha1.Sum(b); return hex.EncodeToString(s[:]) }

const testPOM = `<?xml version="1.0" encoding="ISO-8859-1"?><!-- x --><project><name>caf` + "\xe9" + `</name></project>`

func TestMavenDeploy(t *testing.T) {
	f, _, _ := mavenFixture(t)
	var audits []AuditEvent
	f.svc.Audit = func(_ context.Context, ev AuditEvent) { audits = append(audits, ev) }
	dir := "libs/com/acme/core/1.0.0/core-1.0.0"
	jar := testWheel("one") // any zip archive
	f.mavenPut(dir+".jar", jar, http.StatusCreated)
	f.mavenPut(dir+".jar.sha1", []byte(sha1Hex(jar)), http.StatusCreated)
	f.mavenPut(dir+".jar.md5", []byte("00000000000000000000000000000000"), http.StatusBadRequest)
	f.mavenPut(dir+".jar.sha1", []byte(strings.ToUpper(sha1Hex(jar))+"  core-1.0.0.jar\n"), http.StatusCreated)
	f.mavenPut(dir+".jar.sha1", nil, http.StatusBadRequest)
	f.mavenPut(dir+"-sources.jar.sha1", []byte(sha1Hex(jar)), http.StatusNotFound)
	f.mavenPut(dir+".pom", []byte(testPOM), http.StatusCreated)
	f.mavenPut(dir+".jar.asc", []byte("-----BEGIN PGP SIGNATURE-----"), http.StatusCreated)
	f.mavenPut(dir+".module", []byte("{}"), http.StatusCreated)
	// The client's metadata is dropped: it does not know what others deployed
	for _, m := range []string{"libs/com/acme/core/maven-metadata.xml", "libs/com/acme/core/maven-metadata.xml.sha1", "libs/com/acme/maven-metadata.xml"} {
		f.mavenPut(m, []byte("<metadata><versioning><release>9</release></versioning></metadata>"), http.StatusCreated)
	}

	if got := f.mavenGet(dir+".jar", http.StatusOK); got != string(jar) {
		t.Error("the jar changed")
	}
	if got := f.mavenGet(dir+".jar.sha1", http.StatusOK); got != sha1Hex(jar) {
		t.Errorf("sha1 %q", got)
	}
	if got := f.mavenGet("libs/com/acme/core/maven-metadata.xml", http.StatusOK); !strings.Contains(got, "<release>1.0.0</release>") {
		t.Error(got)
	}
	a := f.mem.artifacts[0]
	if a.Name != "com/acme/core/1.0.0/core-1.0.0.jar" || a.Version != "1.0.0" || a.Type != "maven" || a.Metadata["original_filename"] != "core-1.0.0.jar" {
		t.Errorf("%+v", a)
	}
	if len(f.scanned) != 4 || len(audits) != 4 || audits[0].Action != "registry.push" {
		t.Errorf("%d scanned, audits %+v", len(f.scanned), audits)
	}

	// The same file again is fine (a deploy is repeated), another one is not
	f.mavenPut(dir+".jar", jar, http.StatusOK)
	if msg := f.mavenPut(dir+".jar", testWheel("two"), http.StatusConflict); !strings.Contains(msg, "immutable") {
		t.Error(msg)
	}
	if f.mavenGet(dir+".jar", http.StatusOK) != string(jar) || len(f.mem.artifacts) != 4 || len(f.scanned) != 4 {
		t.Error("the refused file left something")
	}
	if last := audits[len(audits)-1]; last.Action != "registry.denied" || last.Success {
		t.Errorf("%+v", last)
	}
	if left, _ := os.ReadDir(f.svc.UploadDir); len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}
}

func TestMavenDeploySnapshots(t *testing.T) {
	f, _, _ := mavenFixture(t)
	dir := "libs/com/acme/core/1.1-SNAPSHOT/"
	for _, n := range []string{"20260101.120000-1", "20260102.120000-2"} {
		f.mavenPut(dir+"core-1.1-"+n+".jar", testWheel(n), http.StatusCreated)
		f.mavenPut(dir+"core-1.1-"+n+"-sources.jar", testWheel(n), http.StatusCreated)
	}
	f.mavenPut(dir+"core-1.1-20260102.120000-2.jar", testWheel("other"), http.StatusConflict)
	if doc := f.mavenGet(dir+"maven-metadata.xml", http.StatusOK); !strings.Contains(doc, "<buildNumber>2<") {
		t.Error(doc)
	}
	for _, a := range f.mem.artifacts {
		if a.Version != "1.1-SNAPSHOT" {
			t.Errorf("%s has version %s", a.Name, a.Version)
		}
	}

	// Without a build timestamp each deploy replaces the file
	for i, content := range []string{"first", "second"} {
		jar := testWheel(content)
		f.mavenPut(dir+"core-1.1-SNAPSHOT.jar", jar, http.StatusCreated)
		f.mavenPut(dir+"core-1.1-SNAPSHOT.jar.sha1", []byte(sha1Hex(jar)), http.StatusCreated)
		if f.mavenGet(dir+"core-1.1-SNAPSHOT.jar", http.StatusOK) != string(jar) || len(f.mem.artifacts) != 5 || len(f.scanned) != 5+i {
			t.Errorf("%s: %d artifacts, %d scans", content, len(f.mem.artifacts), len(f.scanned))
		}
	}
	// A refused replacement keeps the file that is there
	for _, refusal := range []error{repository.ErrUnderLegalHold, repository.ErrPromoted, &repository.ReleaseProtectedError{Release: "Gateway 1.0", Until: "2036-12-28"}} {
		inner := f.svc.Backend
		f.svc.Backend = refusingBackend{inner, refusal}
		f.mavenPut(dir+"core-1.1-SNAPSHOT.jar", testWheel("third"), http.StatusForbidden)
		f.svc.Backend = inner
		if f.mavenGet(dir+"core-1.1-SNAPSHOT.jar", http.StatusOK) != string(testWheel("second")) {
			t.Error("the held file changed")
		}
	}
}

type refusingBackend struct {
	Backend
	err error
}

func (b refusingBackend) SaveArtifact(context.Context, *models.Artifact) error { return b.err }

func TestMavenDeployRefusals(t *testing.T) {
	f, _, _ := mavenFixture(t)
	ok := "/maven/libs/com/acme/core/1.0/core-1.0.jar"
	jar := testWheel("x")
	for name, tc := range map[string]struct {
		path, key string
		body      []byte
		status    int
	}{
		"no credentials":     {ok, "", jar, 401},
		"read only":          {ok, "key-a:ro", jar, 403},
		"viewer":             {ok, "key-a:viewer", jar, 403},
		"another tenant":     {ok, "key-b:rw", jar, 404},
		"another format":     {"/maven/js/com/acme/core/1.0/core-1.0.jar", "key-a:rw", jar, 404},
		"remote repository":  {"/maven/central/com/acme/core/1.0/core-1.0.jar", "key-a:rw", jar, 405},
		"no deploy target":   {"/maven/all/com/acme/core/1.0/core-1.0.jar", "key-a:rw", jar, 405},
		"not an archive":     {ok, "key-a:rw", []byte("text"), 400},
		"empty":              {ok, "key-a:rw", nil, 400},
		"too large":          {ok, "key-a:rw", make([]byte, 1<<20+1), 413},
		"not a POM":          {"/maven/libs/com/acme/core/1.0/core-1.0.pom", "key-a:rw", []byte("<html/>"), 400},
		"no XML":             {"/maven/libs/com/acme/core/1.0/core-1.0.pom", "key-a:rw", []byte("text"), 400},
		"wrong file name":    {"/maven/libs/com/acme/core/1.0/other-1.0.jar", "key-a:rw", jar, 400},
		"wrong version":      {"/maven/libs/com/acme/core/1.0/core-1.01.jar", "key-a:rw", jar, 400},
		"no group":           {"/maven/libs/core/1.0/core-1.0.jar", "key-a:rw", jar, 400},
		"parent directory":   {"/maven/libs/com/../core/1.0/core-1.0.jar", "key-a:rw", jar, 400},
		"empty part":         {"/maven/libs/com//core/1.0/core-1.0.jar", "key-a:rw", jar, 400},
		"control characters": {"/maven/libs/com/a%0Ab/core/1.0/core-1.0.jar", "key-a:rw", jar, 400},
		"too long":           {"/maven/libs/" + strings.Repeat("a/", 130) + "core/1.0/core-1.0.jar", "key-a:rw", jar, 400},
	} {
		if w := f.do(http.MethodPut, tc.path, tc.key, bytes.NewReader(tc.body)); w.Code != tc.status {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, tc.status)
		}
	}
	// A connection that breaks
	if w := f.do(http.MethodPut, ok, "key-a:rw", io.MultiReader(bytes.NewReader(jar), brokenReader{})); w.Code != 400 {
		t.Errorf("broken upload: %d", w.Code)
	}
	if len(f.mem.artifacts) != 0 || len(f.scanned) != 0 {
		t.Error("something was stored")
	}
	if left, _ := os.ReadDir(f.svc.UploadDir); len(left) != 0 {
		t.Errorf("staged files left: %v", left)
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestMavenDeployToVirtualRepository(t *testing.T) {
	f, _, _ := mavenFixture(t)
	f.svc.Virtual.(*fakeVirtual).deploy = map[uuid.UUID]*models.Repository{f.repo("all").ID: f.repo("libs")}
	f.mavenPut("all/com/acme/core/1.0/core-1.0.jar", testWheel("x"), http.StatusCreated)
	if f.mem.artifacts[0].RepositoryID != f.repo("libs").ID {
		t.Error("stored in another repository")
	}
	f.mavenGet("all/com/acme/core/1.0/core-1.0.jar", http.StatusOK)
	f.mavenPut("all/com/acme/core/1.0/core-1.0.jar", testWheel("y"), http.StatusConflict)
}

func TestMavenConcurrentDeployKeepsOne(t *testing.T) {
	f, _, _ := mavenFixture(t)
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = f.do(http.MethodPut, "/maven/libs/com/acme/core/1.0/core-1.0.jar", "key-a:rw", bytes.NewReader(testWheel(strings.Repeat("x", i+1)))).Code
		}()
	}
	wg.Wait()
	created := 0
	for _, c := range codes {
		if c == http.StatusCreated {
			created++
		} else if c != http.StatusConflict {
			t.Errorf("status %d", c)
		}
	}
	if created == 0 || f.mavenGet("libs/com/acme/core/1.0/core-1.0.jar", http.StatusOK) == "" {
		t.Errorf("%d created", created)
	}
}

func TestParseMavenPath(t *testing.T) {
	for path, want := range map[string]mavenFile{
		"a/b/1/b-1.jar":                                        {"1", false},
		"a/b_2.13/1.0+x/b_2.13-1.0+x-tests.jar":                {"1.0+x", false},
		"a/b/1.0/b-1.0.tar.gz.asc":                             {"1.0", false},
		"a/b/1.1-SNAPSHOT/b-1.1-20260101.120000-1-sources.jar": {"1.1-SNAPSHOT", false},
		"a/b/1.1-SNAPSHOT/b-1.1-SNAPSHOT.pom":                  {"1.1-SNAPSHOT", true},
		"a/b/SNAPSHOT/b-20260101.120000-1.jar":                 {"SNAPSHOT", false},
	} {
		if got, err := parseMavenPath(path); err != nil || got != want {
			t.Errorf("%s: %+v %v", path, got, err)
		}
	}
	for _, path := range []string{"a/b/1/b-1", "a/b/1/b-1.", "a/b/1/b-1x.jar", "a/b/1.0/b-1.0-", "a/b/1/.b-1.jar", "a/b c/1/b c-1.jar", "archetype-catalog.xml"} {
		if _, err := parseMavenPath(path); err == nil {
			t.Errorf("%s accepted", path)
		}
	}
}
