package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/securestor/securestor/internal/remoteupstream"
	"golang.org/x/crypto/blake2b"
)

// A remote repository's own endpoint (/pypi/<repo>/...) serves through the
// proxy, and file links in the project page lead back to that endpoint.
func TestServeRemoteRewritesLinksToTheRepository(t *testing.T) {
	file := []byte("wheel contents")
	blake := blake2b.Sum256(file)
	bh := hex.EncodeToString(blake[:])
	filePath := "packages/" + bh[:2] + "/" + bh[2:4] + "/" + bh[4:] + "/demo-1.0-py3-none-any.whl"
	sum := sha256.Sum256(file)

	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(file) }))
	defer files.Close()
	index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="%s/%s#sha256=%x">demo</a>`, files.URL, filePath, sum)
	}))
	defer index.Close()

	h, r := newTestProxy(t, func(c *proxyConfig) {
		c.upstreams.pypiIndex = index.URL
		c.upstreams.pypiFiles = files.URL
	})
	tenant := uuid.New()
	r.GET("/pypi/:repo/*path", func(c *gin.Context) {
		h.ServeRemote(c, "pypi", strings.TrimPrefix(c.Param("path"), "/"), "/pypi/"+c.Param("repo"), tenant, uuid.Nil)
	})

	w := proxyGet(r, "/pypi/pypi-remote/simple/demo/", map[string]string{"Host": "registry.test"})
	if w.Code != http.StatusOK {
		t.Fatalf("index status %d: %s", w.Code, w.Body.String())
	}
	want := `href="http://registry.test/pypi/pypi-remote/` + filePath + `#sha256=`
	if !strings.Contains(w.Body.String(), want) {
		t.Fatalf("links not rewritten to the repository: %s", w.Body.String())
	}
	if w := proxyGet(r, "/pypi/pypi-remote/"+filePath, nil); w.Code != http.StatusOK || w.Body.String() != string(file) {
		t.Fatalf("file status %d", w.Code)
	}
	if w := proxyGet(r, "/pypi/pypi-remote/../etc/passwd", nil); w.Code == http.StatusOK {
		t.Fatal("traversal path served")
	}
}

// remoteupstream accepts exactly the hosts the proxy fetches from.
func TestRemoteUpstreamsMatchProxy(t *testing.T) {
	u := defaultProxyUpstreams()
	for format, base := range map[string]string{"pypi": u.pypiIndex, "npm": u.npm, "maven": u.maven, "docker": u.docker} {
		if err := remoteupstream.Check(format, base); err != nil {
			t.Errorf("%s: proxy upstream %s refused: %v", format, base, err)
		}
		host, _ := url.Parse(remoteupstream.Suggested(format))
		proxyHost, _ := url.Parse(base)
		if host.Host != proxyHost.Host {
			t.Errorf("%s: suggested %s, proxy fetches from %s", format, host.Host, proxyHost.Host)
		}
	}
}

// Indexes would take the name of the folder that the files go to.
func TestIndexesAreNotCopiedToNodes(t *testing.T) {
	h := &RemoteProxyHandler{}
	for name, tt := range map[string]struct {
		spec *proxySpec
		want bool
	}{
		"npm version list": {h.npmPackumentSpec("express", false), false},
		"npm package":      {&proxySpec{artifactType: "npm", artifactPath: "express/-/express-4.0.0.tgz"}, true},
		"docker tag":       {&proxySpec{artifactType: "docker", mutable: true, dockerManifest: true}, true},
	} {
		if got := tt.spec.copied(); got != tt.want {
			t.Errorf("%s: copied %v", name, got)
		}
	}
}
