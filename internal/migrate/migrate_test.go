package migrate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileNameParsing(t *testing.T) {
	for _, c := range []struct{ file, name, version, typ string }{
		{"my_pkg-1.0-py3-none-any.whl", "my_pkg", "1.0", "bdist_wheel"},
		{"numpy-1.26.4-1-cp312-cp312-manylinux_2_17_x86_64.whl", "numpy", "1.26.4", "bdist_wheel"},
		{"my-old-pkg-2.0.tar.gz", "my-old-pkg", "2.0", "sdist"},
		{"pkg-0.1.zip", "pkg", "0.1", "sdist"},
	} {
		n, v, typ, ok := PyPIFileInfo(c.file)
		if !ok || n != c.name || v != c.version || typ != c.typ {
			t.Errorf("%s: got %s %s %s %v", c.file, n, v, typ, ok)
		}
	}
	if _, _, _, ok := PyPIFileInfo("index.html"); ok {
		t.Error("index.html parsed as a distribution")
	}
	if n, v, ok := npmPathInfo("@acme/util/-/util-1.2.3-rc.1.tgz"); !ok || n != "@acme/util" || v != "1.2.3-rc.1" {
		t.Errorf("npm path: %s %s %v", n, v, ok)
	}
	if n, v := GenericCoordinates("com/acme/lib/1.4.2/lib-1.4.2-sources.jar"); n != "com/acme/lib/1.4.2/lib-1.4.2-sources.jar" || v != "1.4.2" {
		t.Errorf("maven coordinates: %s %s", n, v)
	}
	if _, v := GenericCoordinates("tools/installer.sh"); v != "0" {
		t.Errorf("generic version %s", v)
	}
	for p, want := range map[string]bool{"a/b/maven-metadata.xml": true, "a/lib-1.jar.sha1": true, "a/lib-1.jar": false, "a/lib-1.jar.asc": false} {
		if IsMavenMetadata(p) != want {
			t.Errorf("IsMavenMetadata(%s) != %v", p, want)
		}
	}
}

func TestSemverOrdering(t *testing.T) {
	jobs := []job{{item: Item{Path: "x/-/x-1.10.0.tgz"}}, {item: Item{Path: "x/-/x-1.9.9.tgz"}}, {item: Item{Path: "x/-/x-2.0.0-rc.1.tgz"}}, {item: Item{Path: "x/-/x-weird.tgz"}}}
	assignNPMLatest(jobs)
	for _, j := range jobs {
		if j.latest != "1.10.0" {
			t.Fatalf("%s: latest %q", j.item.Path, j.latest)
		}
	}
}

// Artifactory and Nexus answer docker requests with a Bearer challenge.
func TestRegistryTokenChallenge(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if u, p, _ := r.BasicAuth(); u != "ci" || p != "pw" || r.URL.Query().Get("scope") != "repository:app:pull" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"token":"t0k"}`)
		case "/v2/app/tags/list":
			if r.Header.Get("Authorization") != "Bearer t0k" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="reg",scope="repository:app:pull"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, `{"name":"app","tags":["1","2"]}`)
		}
	}))
	defer srv.Close()
	r := &Registry{Root: srv.URL, Client: &Client{Creds: Credentials{User: "ci", Password: "pw"}}}
	tags, err := r.Tags(context.Background(), "app")
	if err != nil || strings.Join(tags, ",") != "1,2" {
		t.Fatalf("tags %v, err %v", tags, err)
	}

	// A realm on another host never receives the credentials
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); ok {
			t.Error("credentials sent to a foreign token realm")
		}
	}))
	defer evil.Close()
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token"`, evil.URL))
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv2.Close()
	r2 := &Registry{Root: srv2.URL, Client: &Client{Creds: Credentials{User: "ci", Password: "pw"}}}
	if _, err := r2.Tags(context.Background(), "app"); err == nil || !strings.Contains(err.Error(), "token realm") {
		t.Fatalf("foreign realm: %v", err)
	}
}

func TestGenericUploadAndLogin(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			var body map[string]string
			json.NewDecoder(r.Body).Decode(&body)
			if body["username"] == "admin" && body["password"] == "pw" {
				fmt.Fprint(w, `{"token":"jwt-1"}`)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/v1/artifacts/upload":
			if r.Header.Get("Authorization") != "Bearer jwt-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			r.ParseMultipartForm(1 << 20)
			f, h, _ := r.FormFile("file")
			buf := make([]byte, 64)
			n, _ := f.Read(buf)
			got = map[string]string{"name": r.FormValue("name"), "version": r.FormValue("version"), "repo": r.FormValue("repository_id"),
				"meta": r.FormValue("metadata"), "file": h.Filename, "data": string(buf[:n])}
			w.WriteHeader(http.StatusCreated)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	if _, err := Login(ctx, &Client{}, srv.URL, "admin", "bad"); err == nil {
		t.Fatal("bad password accepted")
	}
	tok, err := Login(ctx, &Client{}, srv.URL, "admin", "pw")
	if err != nil {
		t.Fatal(err)
	}
	d := &Dest{BaseURL: srv.URL, RepoID: "repo-1", Token: tok, Client: &Client{}}
	it := Item{Path: "com/acme/lib/1.0/lib-1.0.jar"}
	if err := d.UploadGeneric(ctx, it, []byte("jar"), "nexus:maven-releases"); err != nil {
		t.Fatal(err)
	}
	if got["name"] != it.Path || got["version"] != "1.0" || got["repo"] != "repo-1" || got["file"] != "lib-1.0.jar" || got["data"] != "jar" ||
		!strings.Contains(got["meta"], `"migrated_from":"nexus:maven-releases"`) {
		t.Fatalf("upload fields: %v", got)
	}
}

func TestRetriesServerErrorsOnly(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path == "/flaky" && calls < 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/missing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	c := &Client{Retries: 2}
	if b, err := c.get(context.Background(), srv.URL+"/flaky"); err != nil || string(b) != "ok" {
		t.Fatalf("flaky: %q %v", b, err)
	}
	calls = 0
	if _, err := c.get(context.Background(), srv.URL+"/missing"); !IsStatus(err, 404) || calls != 1 {
		t.Fatalf("404 retried %d times (%v)", calls, err)
	}
}
