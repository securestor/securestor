package depversions

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompareAndUpdateKind(t *testing.T) {
	tests := []struct {
		a, b string
		cmp  int
		kind string
	}{
		{"1.2.3", "1.2.3", 0, ""},
		{"1.2.3", "1.2.4", -1, UpdatePatch},
		{"1.2.3", "1.3.0", -1, UpdateMinor},
		{"1.9.9", "2.0.0", -1, UpdateMajor},
		{"v1.2.3", "1.2.3", 0, ""},
		{"1.2", "1.2.0", 0, ""},
		{"1.10.0", "1.9.0", 1, ""},
		{"2.0.0-rc.1", "2.0.0", -1, UpdateOther},
		{"2.0.0-rc.2", "2.0.0-rc.10", -1, UpdateOther},
		{"2.0.0rc1", "2.0.0", -1, UpdateOther},            // PEP 440
		{"5.3.20.Final", "5.3.21.Final", -1, UpdatePatch}, // Maven
		{"32.1.3-jre", "33.0.0-jre", -1, UpdateMajor},     // Guava
		{"1.0.0+build.5", "1.0.0", 0, ""},                 // build metadata
		{"1!2.0", "1!2.1", -1, UpdateMinor},               // PEP 440 epoch
		{"2.0.0", "1.0.0", 1, ""},                         // newer than the registry's latest
	}
	for _, tt := range tests {
		cmp, ok := Compare(tt.a, tt.b)
		if !ok || cmp != tt.cmp {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tt.a, tt.b, cmp, ok, tt.cmp)
		}
		if k := UpdateKind(tt.a, tt.b); k != tt.kind {
			t.Errorf("UpdateKind(%q, %q) = %q; want %q", tt.a, tt.b, k, tt.kind)
		}
	}
	if _, ok := Compare("a1b2c3d", "1.0.0"); ok {
		t.Error("a commit hash is not comparable")
	}
}

func TestIsPrereleaseAndHighestStable(t *testing.T) {
	for v, want := range map[string]bool{
		"1.0.0": false, "1.0.0-beta.1": true, "1.0.0-SNAPSHOT": true, "2.0.0rc1": true,
		"5.3.0.Final": false, "33.0.0-jre": false, "1.0.post1": false, "6.0.0-preview.1": true,
	} {
		if got := IsPrerelease(v); got != want {
			t.Errorf("IsPrerelease(%q) = %v", v, got)
		}
	}
	if got := highestStable([]string{"1.0.0", "1.10.0", "1.9.0", "2.0.0-rc.1", ""}); got != "1.10.0" {
		t.Errorf("highestStable = %q", got)
	}
}

func TestParsePURL(t *testing.T) {
	tests := map[string]Package{
		"pkg:npm/%40types/node@20.1.0":                                  {"npm", "@types", "node"},
		"pkg:npm/lodash@4.17.21":                                        {"npm", "", "lodash"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar": {"maven", "org.apache.logging.log4j", "log4j-core"},
		"pkg:golang/github.com/gin-gonic/gin@v1.9.1":                    {"golang", "github.com/gin-gonic", "gin"},
		"pkg:pypi/Django_Rest@3.0":                                      {"pypi", "", "django-rest"},
		"pkg:cargo/serde@1.0.0#src":                                     {"cargo", "", "serde"},
	}
	for purl, want := range tests {
		got, ok := ParsePURL(purl)
		if !ok || got != want {
			t.Errorf("ParsePURL(%q) = %+v, %v; want %+v", purl, got, ok, want)
		}
	}
	for _, bad := range []string{"", "npm/lodash", "pkg:npm", "pkg:npm/"} {
		if _, ok := ParsePURL(bad); ok {
			t.Errorf("ParsePURL(%q) should fail", bad)
		}
	}
}

func TestEscapeGoModule(t *testing.T) {
	if got := escapeGoModule("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Fatalf("escapeGoModule = %q", got)
	}
}

// fakeRegistries serves one canned answer per registry path.
func fakeRegistries(t *testing.T, hits *atomic.Int32) Registries {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.EscapedPath() {
		case "/npm/lodash/latest":
			_, _ = w.Write([]byte(`{"version":"4.17.21"}`))
		case "/npm/@types%2Fnode/latest":
			_, _ = w.Write([]byte(`{"version":"22.0.0"}`))
		case "/pypi/pypi/django/json":
			_, _ = w.Write([]byte(`{"info":{"version":"5.1.4"},"releases":{}}`))
		case "/maven/org/apache/logging/log4j/log4j-core/maven-metadata.xml":
			_, _ = w.Write([]byte(`<metadata><versioning><release>3.0.0-beta2</release><versions><version>2.14.1</version><version>2.24.3</version><version>3.0.0-beta2</version></versions></versioning></metadata>`))
		case "/go/github.com/!burnt!sushi/toml/@latest":
			_, _ = w.Write([]byte(`{"Version":"v1.4.0"}`))
		case "/cargo/api/v1/crates/serde":
			if r.Header.Get("User-Agent") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"crate":{"max_stable_version":"1.0.215"}}`))
		case "/nuget/v3-flatcontainer/newtonsoft.json/index.json":
			_, _ = w.Write([]byte(`{"versions":["12.0.3","13.0.3","14.0.0-beta1"]}`))
		case "/gems/api/v1/versions/rails/latest.json":
			_, _ = w.Write([]byte(`{"version":"8.0.1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return Registries{
		NPM: srv.URL + "/npm", PyPI: srv.URL + "/pypi", Maven: srv.URL + "/maven", Go: srv.URL + "/go",
		Cargo: srv.URL + "/cargo", NuGet: srv.URL + "/nuget", RubyGems: srv.URL + "/gems",
	}
}

func TestLatestManyAcrossRegistries(t *testing.T) {
	var hits atomic.Int32
	c := NewChecker(Config{Enabled: true, Registries: fakeRegistries(t, &hits), Budget: 5 * time.Second})
	pkgs := []Package{
		{"npm", "", "lodash"}, {"npm", "@types", "node"}, {"pypi", "", "django"},
		{"maven", "org.apache.logging.log4j", "log4j-core"}, {"golang", "github.com/BurntSushi", "toml"},
		{"cargo", "", "serde"}, {"nuget", "", "newtonsoft.json"}, {"gem", "", "rails"},
		{"npm", "", "private-internal-pkg"}, {"deb", "debian", "openssl"},
		{"npm", "", "lodash"}, // duplicate: one lookup
	}
	got := c.LatestMany(context.Background(), pkgs)
	want := map[Package]string{
		pkgs[0]: "4.17.21", pkgs[1]: "22.0.0", pkgs[2]: "5.1.4", pkgs[3]: "2.24.3",
		pkgs[4]: "v1.4.0", pkgs[5]: "1.0.215", pkgs[6]: "13.0.3", pkgs[7]: "8.0.1",
	}
	for p, v := range want {
		if got[p].Latest != v || got[p].Err != nil {
			t.Errorf("%+v: %+v, want %s", p, got[p], v)
		}
	}
	if r := got[pkgs[8]]; !r.NotFound {
		t.Errorf("unknown package: %+v", r)
	}
	if _, ok := got[pkgs[9]]; ok {
		t.Error("an unsupported ecosystem must not be looked up")
	}
	if n := hits.Load(); n != 9 {
		t.Errorf("registry hits = %d, want 9", n)
	}
	// A second scan is served from the cache, not-found answers included.
	c.LatestMany(context.Background(), pkgs)
	if n := hits.Load(); n != 9 {
		t.Errorf("registry hits after a cached run = %d, want 9", n)
	}
}

func TestLatestManyTripsBreakerOnUnreachableRegistry(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := NewChecker(Config{Enabled: true, Registries: Registries{NPM: srv.URL}, Concurrency: 1, Budget: 5 * time.Second})
	var pkgs []Package
	for i := 0; i < 40; i++ {
		pkgs = append(pkgs, Package{Ecosystem: "npm", Name: "pkg" + strings.Repeat("x", i)})
	}
	got := c.LatestMany(context.Background(), pkgs)
	if n := hits.Load(); n != breakerFailures {
		t.Fatalf("registry hits = %d, want the breaker to stop at %d", n, breakerFailures)
	}
	if len(got) != breakerFailures {
		t.Fatalf("results = %d", len(got))
	}
	for _, r := range got {
		if r.Err == nil || strings.Contains(r.Err.Error(), "?") {
			t.Fatalf("want an error without a query string, got %+v", r)
		}
	}
}

func TestDisabledCheckerLooksNothingUp(t *testing.T) {
	var hits atomic.Int32
	c := NewChecker(Config{Enabled: false, Registries: fakeRegistries(t, &hits)})
	if got := c.LatestMany(context.Background(), []Package{{"npm", "", "lodash"}}); len(got) != 0 || hits.Load() != 0 {
		t.Fatalf("disabled checker looked up %d packages", len(got))
	}
	var nilChecker *Checker
	if nilChecker.Enabled() {
		t.Fatal("nil checker must be disabled")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("DEPENDENCY_OUTDATED_CHECK", "off")
	t.Setenv("DEPENDENCY_REGISTRY_NPM_URL", "https://mirror.example.com/npm/")
	t.Setenv("DEPENDENCY_OUTDATED_MAX_LOOKUPS", "250")
	cfg := ConfigFromEnv()
	if cfg.Enabled || cfg.Registries.NPM != "https://mirror.example.com/npm" || cfg.MaxLookups != 250 {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.Registries.PyPI != DefaultRegistries().PyPI {
		t.Fatal("unset registries keep their default")
	}
}
