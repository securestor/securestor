package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/downloadgate"
)

type fakeAdvisories struct{ malicious, fixes string }

func (f fakeAdvisories) Malicious(v string) string {
	if v != "" && v == f.malicious {
		return "MAL-2026-1"
	}
	return ""
}
func (f fakeAdvisories) Fixes(v string) bool { return v != "" && v == f.fixes }

const blake = "packages/aa/bb/cccc/"

// registries imitates npm, PyPI, NuGet and Maven Central with one package,
// "pkg": 1.0.0 is a year old, 1.1.0 an hour, 2.0.0-beta a year.
func registries(t *testing.T, downloads *atomic.Int32) *httptest.Server {
	t.Helper()
	old, fresh := time.Now().Add(-365*24*time.Hour).UTC(), time.Now().Add(-time.Hour).UTC()
	released := map[string]time.Time{"1.0.0": old, "1.1.0": fresh, "2.0.0-beta": old}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		p := r.URL.Path
		switch {
		case p == "/pkg":
			versions, times := map[string]any{}, map[string]any{"created": old}
			for v, at := range released {
				versions[v] = map[string]any{"dist": map[string]any{"tarball": srv.URL + "/pkg/-/pkg-" + v + ".tgz"}}
				times[v] = at.Format(time.RFC3339Nano)
			}
			doc := map[string]any{"name": "pkg", "versions": versions, "dist-tags": map[string]any{"latest": "1.1.0", "next": "2.0.0-beta", "new": "1.1.0"}}
			if !strings.Contains(r.Header.Get("Accept"), npmAbbreviatedAccept) {
				doc["time"] = times // the short document has no dates
			}
			send(doc)
		case p == "/simple/pkg/" && r.Header.Get("Accept") == pypiJSONAccept:
			send(map[string]any{"files": []any{
				map[string]any{"url": srv.URL + "/" + blake + "pkg-1.0.0.tar.gz", "upload-time": old.Format(time.RFC3339Nano)},
				map[string]any{"url": srv.URL + "/" + blake + "pkg-1.1.0-py3-none-any.whl", "upload-time": fresh.Format(time.RFC3339Nano)},
			}})
		case p == "/simple/pkg/":
			for _, f := range []string{"pkg-1.0.0.tar.gz", "pkg-1.1.0-py3-none-any.whl"} {
				fmt.Fprintf(w, "<a href=\"%s/%s%s#sha256=00\" data-requires-python=\"&gt;=3.8\" >%s</a><br />\n", srv.URL, blake, f, f)
			}
		case p == "/v3-flatcontainer/pkg/index.json":
			send(map[string]any{"versions": []string{"1.0.0", "1.1.0"}})
		case p == "/v3/registration5-gz-semver2/pkg/index.json":
			page := srv.URL + "/v3/registration5-gz-semver2/pkg/page/1.0.0/1.1.0.json"
			send(map[string]any{"count": 1, "items": []any{map[string]any{"@id": page, "count": 2}}})
		case strings.HasPrefix(p, "/v3/registration5-gz-semver2/pkg/page/"):
			leaf := func(v string, published time.Time) any {
				return map[string]any{"@id": srv.URL + "/v3/registration5-gz-semver2/pkg/" + v + ".json",
					"commitTimeStamp": released[v], "catalogEntry": map[string]any{"version": v, "published": published}}
			}
			unlisted := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
			send(map[string]any{"count": 2, "items": []any{leaf("1.0.0", unlisted), leaf("1.1.0", unlisted)}})
		case r.Method == http.MethodHead && strings.HasSuffix(p, ".pom"):
			v := strings.Split(p, "/")
			w.Header().Set("Last-Modified", released[v[len(v)-2]].Format(http.TimeFormat))
		case p == "/broken":
			http.Error(w, "down", http.StatusInternalServerError)
		default:
			downloads.Add(1)
			_, _ = w.Write([]byte("bytes"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func screenedProxy(t *testing.T, policy downloadgate.Policy, adv fakeAdvisories) (*RemoteProxyHandler, http.Handler, *atomic.Int32) {
	t.Helper()
	var downloads atomic.Int32
	srv := registries(t, &downloads)
	h, r := newTestProxy(t, func(c *proxyConfig) {
		u := &c.upstreams
		u.npm, u.pypiIndex, u.pypiFiles, u.nugetAPI, u.maven = srv.URL, srv.URL, srv.URL, srv.URL, srv.URL
	})
	h.advisories = func(_ context.Context, _, name string) (packageAdvisories, error) {
		if name == "lookup-fails" {
			return nil, errors.New("database away")
		}
		return adv, nil
	}
	h.scanFile = func(context.Context, string, string, string) (proxyScanResult, error) { return proxyScanResult{}, nil }
	h.gateCachedState = func(context.Context, uuid.UUID, string) (downloadgate.ScanState, bool, error) {
		return downloadgate.ScanState{Scanned: true}, true, nil
	}
	h.SetDownloadGate(downloadgate.New(nil, policy))
	return h, r, &downloads
}

func files(version string) map[string]string {
	return map[string]string{
		"npm":   "/api/v1/proxy/npm/pkg/-/pkg-" + version + ".tgz",
		"pypi":  "/api/v1/proxy/pypi/" + blake + map[string]string{"1.0.0": "pkg-1.0.0.tar.gz", "1.1.0": "pkg-1.1.0-py3-none-any.whl"}[version],
		"nuget": "/api/v1/proxy/nuget/v3/flatcontainer/pkg/" + version + "/pkg." + version + ".nupkg",
		"maven": "/api/v1/proxy/maven/org/acme/pkg/" + version + "/pkg-" + version + ".jar",
	}
}

func TestProxyRefusesMaliciousPackages(t *testing.T) {
	_, r, downloads := screenedProxy(t, downloadgate.DefaultPolicy(), fakeAdvisories{malicious: "1.1.0"})
	for format, path := range files("1.1.0") {
		w := proxyGet(r, path, nil)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "known malicious package") || !strings.Contains(w.Body.String(), "MAL-2026-1") {
			t.Errorf("%s: %d %s", format, w.Code, w.Body)
		}
	}
	if downloads.Load() != 0 {
		t.Error("malware was downloaded")
	}
	for format, path := range files("1.0.0") {
		if w := proxyGet(r, path, nil); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", format, w.Code, w.Body)
		}
	}
	// Already in the cache when it became known
	h, r, _ := screenedProxy(t, downloadgate.DefaultPolicy(), fakeAdvisories{})
	path := files("1.1.0")["npm"]
	if w := proxyGet(r, path, nil); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}
	h.advisories = func(context.Context, string, string) (packageAdvisories, error) {
		return fakeAdvisories{malicious: "1.1.0"}, nil
	}
	if w := proxyGet(r, path, nil); w.Code != http.StatusForbidden {
		t.Errorf("cached malware served: %d", w.Code)
	}
	if name, err := h.KnownMalicious(context.Background(), "npm:pkg/-/pkg-1.1.0.tgz"); err != nil || !strings.HasPrefix(name, "pkg 1.1.0") {
		t.Errorf("%q %v", name, err)
	}
	// A lookup that fails is not a clean result
	if w := proxyGet(r, "/api/v1/proxy/npm/pkg/-/pkg-1.0.0.tgz", nil); w.Code != http.StatusOK {
		t.Error(w.Code)
	}
	_, r, _ = screenedProxy(t, downloadgate.DefaultPolicy(), fakeAdvisories{})
	if w := proxyGet(r, "/api/v1/proxy/npm/lookup-fails/-/lookup-fails-1.0.0.tgz", nil); w.Code != http.StatusForbidden {
		t.Errorf("failed lookup: %d", w.Code)
	}
}

func waiting(change func(*downloadgate.Policy)) downloadgate.Policy {
	p := downloadgate.DefaultPolicy()
	p.MinAge = 72 * time.Hour
	if change != nil {
		change(&p)
	}
	return p
}

func TestNewVersionsWait(t *testing.T) {
	_, r, downloads := screenedProxy(t, waiting(nil), fakeAdvisories{})
	for format, path := range files("1.1.0") {
		w := proxyGet(r, path, nil)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "1.1.0 is too new") || !strings.Contains(w.Body.String(), "wait 3 days") {
			t.Errorf("%s: %d %s", format, w.Code, w.Body)
		}
	}
	if downloads.Load() != 0 {
		t.Error("a version that waits was downloaded")
	}
	for format, path := range files("1.0.0") {
		if w := proxyGet(r, path, nil); w.Code != http.StatusOK {
			t.Errorf("%s: %d %s", format, w.Code, w.Body)
		}
	}
	// No date: it could be new
	if w := proxyGet(r, "/api/v1/proxy/npm/broken/-/broken-1.0.0.tgz", nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "could not be read") {
		t.Errorf("no date: %d %s", w.Code, w.Body)
	}

	for name, tc := range map[string]struct {
		policy downloadgate.Policy
		adv    fakeAdvisories
	}{
		"a security fix": {waiting(nil), fakeAdvisories{fixes: "1.1.0"}},
		"an exception":   {waiting(func(p *downloadgate.Policy) { p.Exceptions = []string{"pkg", "org.acme:*"} }), fakeAdvisories{}},
		"warn mode":      {waiting(func(p *downloadgate.Policy) { p.Mode = downloadgate.ModeWarn }), fakeAdvisories{}},
		"no minimum age": {downloadgate.DefaultPolicy(), fakeAdvisories{}},
		"gate off":       {waiting(func(p *downloadgate.Policy) { p.Mode = downloadgate.ModeOff }), fakeAdvisories{}},
	} {
		_, r, _ := screenedProxy(t, tc.policy, tc.adv)
		for format, path := range files("1.1.0") {
			w := proxyGet(r, path, nil)
			if w.Code != http.StatusOK {
				t.Errorf("%s, %s: %d %s", name, format, w.Code, w.Body)
			}
			if warned := w.Header().Get("X-SecureStor-Policy-Warning") != ""; warned != (name == "warn mode") {
				t.Errorf("%s, %s: warning %v", name, format, warned)
			}
		}
		if w := proxyGet(r, "/api/v1/proxy/npm/pkg", nil); !strings.Contains(w.Body.String(), "1.1.0") {
			t.Errorf("%s: left out of the list", name)
		}
	}
}

func TestVersionListsLeaveOutWithheldVersions(t *testing.T) {
	for name, tc := range map[string]struct {
		policy downloadgate.Policy
		adv    fakeAdvisories
	}{
		"too new":   {waiting(nil), fakeAdvisories{}},
		"malicious": {downloadgate.DefaultPolicy(), fakeAdvisories{malicious: "1.1.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, r, _ := screenedProxy(t, tc.policy, tc.adv)
			for _, accept := range []string{"application/json", npmAbbreviatedAccept} {
				w := proxyGet(r, "/api/v1/proxy/npm/pkg", map[string]string{"Accept": accept})
				var doc struct {
					Versions map[string]any    `json:"versions"`
					Tags     map[string]string `json:"dist-tags"`
					Time     map[string]any    `json:"time"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
					t.Fatal(err)
				}
				if len(doc.Versions) != 2 || doc.Versions["1.1.0"] != nil || doc.Time["1.1.0"] != nil {
					t.Errorf("npm: %s", w.Body)
				}
				// latest falls back to the newest stable version, not to the beta
				if want := map[string]string{"latest": "1.0.0", "next": "2.0.0-beta"}; !reflect.DeepEqual(doc.Tags, want) {
					t.Errorf("npm tags: %v", doc.Tags)
				}
				if got := w.Header().Get(headerWithheld); got != "1.1.0" {
					t.Errorf("header %q", got)
				}
			}
			for _, path := range []string{"pypi/simple/pkg/", "nuget/v3/flatcontainer/pkg/index.json", "nuget/v3/registration/pkg/page/1.0.0/1.1.0.json"} {
				w := proxyGet(r, "/api/v1/proxy/"+path, nil)
				body := strings.ReplaceAll(w.Body.String(), "page/1.0.0/1.1.0", "")
				if w.Code != http.StatusOK || !strings.Contains(body, "1.0.0") || strings.Contains(body, "1.1.0") {
					t.Errorf("%s: %d %s", path, w.Code, w.Body)
				}
			}
		})
	}
}

func TestProxiedPackages(t *testing.T) {
	for _, tc := range []struct {
		format, path string
		want         []packageVersion
	}{
		{"npm", "pkg/-/pkg-1.0.0-rc.1.tgz", []packageVersion{{"pkg", "1.0.0-rc.1"}}},
		{"npm", "@acme/ui/-/ui-1.0.0.tgz", []packageVersion{{"@acme/ui", "1.0.0"}}},
		{"npm", "pkg", nil},
		{"pypi", blake + "Foo_Bar-1.0-py3-none-any.whl.metadata", []packageVersion{{"foo-bar", "1.0"}}},
		{"pypi", blake + "foo-2bar-1.0.tar.gz", []packageVersion{{"foo-2bar", "1.0"}}},
		{"pypi", blake + "foo-1.0-1.tar.gz", []packageVersion{{"foo-1-0", "1"}, {"foo", "1.0-1"}}},
		{"pypi", "simple/foo/", nil},
		{"nuget", "v3/flatcontainer/a.b/1.0.0/a.b.1.0.0.nupkg", []packageVersion{{"a.b", "1.0.0"}}},
		{"nuget", "v3/flatcontainer/a.b/index.json", nil},
		{"maven", "org/acme/core/1.0/core-1.0-sources.jar", []packageVersion{{"org.acme:core", "1.0"}}},
		{"maven", "org/acme/core/maven-metadata.xml", nil},
		{"docker", "v2/library/alpine/manifests/latest", nil},
	} {
		if got := proxiedPackages(tc.format, tc.path); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %s: %v, want %v", tc.format, tc.path, got, tc.want)
		}
	}
}
