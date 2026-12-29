package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/securestor/securestor/internal/deb"
	"github.com/securestor/securestor/internal/rpm"
)

// fakeServer stores generic uploads. The first upload is refused by the rate
// limit. With corrupt set, downloads are changed; with failStats, the dashboard
// fails once there are uploads. The other probes answer 404.
func fakeServer(t *testing.T, corrupt, failStats bool) (url string, repositories func() int) {
	t.Helper()
	var mu sync.Mutex
	repos, uploads, content := map[string]bool{}, 0, map[string][]byte{}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/v1/repositories", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer id:secret" {
			reply(w, http.StatusUnauthorized, nil)
		}
	})
	mux.HandleFunc("POST /api/v1/repositories", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		repos["repo-1"] = true
		reply(w, http.StatusCreated, map[string]any{"repository": map[string]string{"id": "repo-1"}})
	})
	mux.HandleFunc("DELETE /api/v1/repositories/{id}", func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		delete(repos, r.PathValue("id"))
	})
	mux.HandleFunc("POST /api/v1/artifacts/upload", func(w http.ResponseWriter, r *http.Request) {
		f, _, err := r.FormFile("file")
		if err != nil {
			reply(w, http.StatusBadRequest, nil)
			return
		}
		data, _ := io.ReadAll(f)
		mu.Lock()
		defer mu.Unlock()
		if uploads++; uploads == 1 {
			w.Header().Set("Retry-After", "1")
			reply(w, http.StatusTooManyRequests, nil)
			return
		}
		id := r.FormValue("name") + "-" + r.FormValue("version")
		content[id] = data
		reply(w, http.StatusCreated, map[string]string{"id": id})
	})
	mux.HandleFunc("GET /api/v1/artifacts/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if corrupt {
			_, _ = io.WriteString(w, "changed")
			return
		}
		_, _ = w.Write(content[r.PathValue("id")])
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `<link href="/static/a.css"><script src="/static/a.js"></script><script src="//elsewhere/b.js"></script>`)
	})
	mux.HandleFunc("GET /static/", func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("the key was sent for a public file")
		}
	})
	mux.HandleFunc("GET /api/v1/repositories/stats", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if failStats && uploads > 0 {
			reply(w, http.StatusBadGateway, nil)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, func() int { mu.Lock(); defer mu.Unlock(); return len(repos) }
}

func testOptions(url string) options {
	generic, _ := findType("generic")
	return options{url: url, types: []packageType{generic}, perType: 1, uploads: 12, workers: []int{1, 4}, sizes: []int{10, 5000}, verify: 1, probe: 20 * time.Millisecond, timeout: 10 * time.Second}
}

func TestRun(t *testing.T) {
	for name, tc := range map[string]struct {
		corrupt   bool
		dashboard bool // fails under load
		token     string
		want      string // in the error, or "" for a pass
	}{
		"all stored":          {token: "id:secret"},
		"changed downloads":   {corrupt: true, token: "id:secret", want: "24 could not be read back correctly"},
		"dashboard fails":     {dashboard: true, token: "id:secret", want: "requests of the web interface failed"},
		"wrong key":           {token: "id:other", want: "401"},
		"no key in the shell": {want: "SECURESTOR_TOKEN"},
	} {
		t.Run(name, func(t *testing.T) {
			url, repositories := fakeServer(t, tc.corrupt, tc.dashboard)
			err := run(context.Background(), testOptions(url), tc.token)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if n := repositories(); n != 0 {
				t.Fatalf("%d repositories left behind", n)
			}
		})
	}
}

func TestParseSize(t *testing.T) {
	for in, want := range map[string]int{"10": 10, "7B": 7, "4KB": 4096, " 1mb ": 1 << 20, "0": 0, "-1KB": 0, "1GB": 0, "300MB": 0} {
		if got, err := parseSize(in); got != want || (err == nil) != (want > 0) {
			t.Errorf("%q: %d, %v, want %d", in, got, err, want)
		}
	}
}

func TestIsLocal(t *testing.T) {
	for host, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "10.0.0.1": false, "localhost.example.com": false} {
		if isLocal(host) != want {
			t.Errorf("isLocal(%q) is not %v", host, want)
		}
	}
}

// The server must accept the packages, and have them where they are read back.
func TestLinuxPackages(t *testing.T) {
	repo := repository{Name: "r"}
	u := debPackage(repo, 12, "payload")
	d, err := deb.Read(bytes.NewReader(u.content), int64(len(u.content)))
	if err != nil {
		t.Fatal(err)
	}
	if want := "/apt/r/" + deb.PoolPath(d.Name, d.ArtifactVersion()); u.download != want {
		t.Errorf("deb: read back from %s, want %s", u.download, want)
	}
	u = rpmPackage(repo, 12, "payload")
	p, err := rpm.Read(bytes.NewReader(u.content), int64(len(u.content)))
	if err != nil {
		t.Fatal(err)
	}
	if want := "/rpm/r/stable/" + rpm.Path(p.Name, p.ArtifactVersion()); u.download != want {
		t.Errorf("rpm: read back from %s, want %s", u.download, want)
	}
}
