package handlers

import (
	"archive/tar"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/securestor/securestor/internal/conan"
)

// ConanCenter. Recipes and packages have revisions, whose files never change; the lists of
// revisions do. Nothing in a file says which library it is, so it is scanned together with a
// conan.lock that does, as a pushed revision is.

var (
	conanListRe  = regexp.MustCompile(`^(latest|revisions|search|revisions/[a-zA-Z0-9]{1,64}/search|revisions/[a-zA-Z0-9]{1,64}/packages/[a-zA-Z0-9]{1,64}/(latest|revisions)|revisions/[a-zA-Z0-9]{1,64}(/packages/[a-zA-Z0-9]{1,64}/revisions/[a-zA-Z0-9]{1,64})?/files)$`)
	conanFileRe  = regexp.MustCompile(`^revisions/[a-zA-Z0-9]{1,64}(/packages/[a-zA-Z0-9]{1,64}/revisions/[a-zA-Z0-9]{1,64})?/files/(conan_(export|sources|package)\.(tgz|txz|tzst)|conanfile\.py|conaninfo\.txt|conanmanifest\.txt)$`)
	conanQueryRe = regexp.MustCompile(`^[a-zA-Z0-9_+.*?@/\[\]<>=~^|, -]{1,200}$`)
)

// conanScanned reports whether a file has code or binaries in it: the recipe is a Python program.
func conanScanned(p string) bool {
	file := path.Base(p)
	return file == conan.RecipeFile || strings.HasPrefix(file, "conan_")
}

// ProxyConan serves v2/conans/... of ConanCenter.
func (h *RemoteProxyHandler) ProxyConan(c *gin.Context) {
	p, ok := h.requestPath(c, "conan")
	if !ok {
		return
	}
	base := h.cfg.upstreams.conan + "/v2/conans/"
	list := func(artifactPath, remotePath, query string) {
		if query != "" {
			remotePath += "?" + query
		}
		h.proxyArtifact(c, &proxySpec{
			artifactType: "conan", artifactPath: artifactPath, variant: query, remoteURL: base + remotePath,
			accept: "application/json", contentType: "application/json", maxBytes: h.cfg.maxMetadataBytes, mutable: true, skipGate: true,
		})
	}
	if p == "v2/conans/search" {
		q := c.DefaultQuery("q", "*")
		if !conanQueryRe.MatchString(q) {
			respondProxyError(c, "conan", http.StatusBadRequest, "invalid_query", "invalid search pattern")
			return
		}
		list("search", "search", url.Values{"q": {q}}.Encode())
		return
	}
	segs := strings.SplitN(p, "/", 7)
	if len(segs) != 7 || segs[0] != "v2" || segs[1] != "conans" {
		respondProxyError(c, "conan", http.StatusNotFound, "not_found", "not found")
		return
	}
	if _, ok := conan.NewRef(segs[2], segs[3], segs[4], segs[5]); !ok {
		respondProxyError(c, "conan", http.StatusBadRequest, "invalid_path", "invalid package reference")
		return
	}
	artifactPath := strings.Join(segs[2:], "/")
	switch rest := segs[6]; {
	case conanListRe.MatchString(rest):
		query := ""
		if strings.HasSuffix(rest, "search") && strings.EqualFold(c.Query("list_only"), "true") {
			query = "list_only=True"
		}
		if h.store != nil && h.conanSettled(c, artifactPath) {
			return
		}
		list(artifactPath, artifactPath, query)
	case conanFileRe.MatchString(rest):
		spec := &proxySpec{
			artifactType: "conan", artifactPath: artifactPath, remoteURL: base + artifactPath,
			maxBytes: h.cfg.maxArtifactBytes, contentType: "application/octet-stream", checksumHeader: "X-Checksum-Sha256",
		}
		if !conanScanned(rest) {
			spec.maxBytes, spec.skipGate = h.cfg.maxMetadataBytes, true
		}
		h.proxyArtifact(c, spec)
	default:
		respondProxyError(c, "conan", http.StatusNotFound, "not_found", "not found")
	}
}

// proxyScanInput is the file to scan for a cached one, and as which type.
func proxyScanInput(artifactType, artifactPath, file string) (scanType, input string, cleanup func(), err error) {
	prepare := map[string]func(artifactPath, file string) (string, error){"conan": conanScanInput, "go": goScanInput, "cargo": cargoScanInput}[artifactType]
	switch {
	case prepare != nil:
		input, err = prepare(artifactPath, file)
		if err != nil {
			return "", "", nil, err
		}
		return artifactType, input, func() { os.Remove(input) }, nil
	case artifactType == "terraform" && strings.HasSuffix(artifactPath, ".zip"): // a provider is a program
		return "generic", file, func() {}, nil
	}
	return artifactType, file, func() {}, nil
}

func conanScanInput(artifactPath, file string) (string, error) {
	segs := strings.Split(artifactPath, "/")
	if len(segs) < 5 {
		return "", fmt.Errorf("not a file of a Conan package: %s", artifactPath)
	}
	ref, ok := conan.NewRef(segs[0], segs[1], segs[2], segs[3])
	if !ok {
		return "", fmt.Errorf("not a file of a Conan package: %s", artifactPath)
	}
	src, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return "", err
	}
	out, err := os.CreateTemp("", "conan-scan-*.tar")
	if err != nil {
		return "", err
	}
	defer out.Close()
	write := func() error {
		tw := tar.NewWriter(out)
		lock := conan.Lock([]conan.Ref{ref})
		for _, f := range []struct {
			name string
			size int64
			r    io.Reader
		}{{conan.LockFile, int64(len(lock)), strings.NewReader(string(lock))}, {path.Base(artifactPath), info.Size(), src}} {
			if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: f.size, Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}); err != nil {
				return err
			}
			if _, err := io.Copy(tw, f.r); err != nil {
				return err
			}
		}
		return tw.Close()
	}
	if err := write(); err != nil {
		os.Remove(out.Name())
		return "", fmt.Errorf("prepare the scan: %w", err)
	}
	return out.Name(), nil
}
