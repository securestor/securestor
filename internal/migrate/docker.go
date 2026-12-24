package migrate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

var manifestAccept = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// Registry is a Docker Registry v2 endpoint. Root is the URL that /v2/ hangs
// off, which may include a path (Artifactory: .../artifactory/api/docker/<repo>).
type Registry struct {
	Root   string
	Client *Client
	// Prefix is put in front of image names (SecureStor: "<repository>/").
	Prefix string

	mu     sync.Mutex
	tokens map[string]string // scope -> bearer token from a token service
}

func (r *Registry) url(p string) string { return strings.TrimRight(r.Root, "/") + "/v2/" + p }

var challengeRe = regexp.MustCompile(`(\w+)="([^"]*)"`)

// do sends a request, answering a Bearer token challenge (WWW-Authenticate)
// with the configured credentials, as docker login does.
func (r *Registry) do(ctx context.Context, method, u, scope string, header http.Header, body []byte) (*http.Response, []byte, error) {
	mk := func() (*http.Request, error) {
		req, err := http.NewRequest(method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		for k, v := range header {
			req.Header[k] = v
		}
		r.mu.Lock()
		tok := r.tokens[scope]
		r.mu.Unlock()
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	}
	resp, data, err := r.Client.Do(ctx, mk)
	if !IsStatus(err, http.StatusUnauthorized) || resp == nil {
		return resp, data, err
	}
	ch := resp.Header.Get("WWW-Authenticate")
	if !strings.HasPrefix(strings.ToLower(ch), "bearer ") {
		return resp, data, err
	}
	params := map[string]string{}
	for _, m := range challengeRe.FindAllStringSubmatch(ch, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	if params["realm"] == "" {
		return resp, data, err
	}
	tok, terr := r.fetchToken(ctx, params["realm"], params["service"], firstNonEmpty(params["scope"], scope))
	if terr != nil {
		return resp, data, fmt.Errorf("registry token: %w", terr)
	}
	r.mu.Lock()
	if r.tokens == nil {
		r.tokens = map[string]string{}
	}
	r.tokens[scope] = tok
	r.mu.Unlock()
	return r.Client.Do(ctx, mk)
}

func (r *Registry) fetchToken(ctx context.Context, realm, service, scope string) (string, error) {
	if !sameOrigin(r.Root, realm) {
		// Only hand credentials to the registry's own token service
		return "", fmt.Errorf("token realm %s is not on %s", redactURL(realm), r.Root)
	}
	q := url.Values{}
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	sep := "?"
	if strings.Contains(realm, "?") {
		sep = "&"
	}
	body, err := r.Client.get(ctx, realm+sep+q.Encode())
	if err != nil {
		return "", err
	}
	var out struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if t := firstNonEmpty(out.Token, out.AccessToken); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("token service returned no token")
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// Catalog lists image names.
func (r *Registry) Catalog(ctx context.Context) ([]string, error) {
	var names []string
	next := r.url("_catalog?n=1000")
	for next != "" {
		resp, body, err := r.do(ctx, http.MethodGet, next, "registry:catalog:*", nil, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Repositories []string `json:"repositories"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		names = append(names, page.Repositories...)
		next = nextLink(r.Root, resp.Header.Get("Link"))
	}
	return names, nil
}

// Tags lists the tags of an image.
func (r *Registry) Tags(ctx context.Context, image string) ([]string, error) {
	var tags []string
	next := r.url(r.Prefix + image + "/tags/list")
	for next != "" {
		resp, body, err := r.do(ctx, http.MethodGet, next, pullScope(r.Prefix+image), nil, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, err
		}
		tags = append(tags, page.Tags...)
		next = nextLink(r.Root, resp.Header.Get("Link"))
	}
	return tags, nil
}

// nextLink resolves a pagination Link header against the registry root.
func nextLink(root, link string) string {
	if link == "" {
		return ""
	}
	start, end := strings.Index(link, "<"), strings.Index(link, ">")
	if start < 0 || end <= start || !strings.Contains(link, `rel="next"`) {
		return ""
	}
	ref, err := url.Parse(link[start+1 : end])
	if err != nil {
		return ""
	}
	base, err := url.Parse(root)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func pullScope(image string) string { return "repository:" + image + ":pull" }
func pushScope(image string) string { return "repository:" + image + ":pull,push" }

func (r *Registry) manifest(ctx context.Context, image, ref string) ([]byte, string, error) {
	resp, body, err := r.do(ctx, http.MethodGet, r.url(r.Prefix+image+"/manifests/"+ref), pullScope(r.Prefix+image), http.Header{"Accept": {manifestAccept}}, nil)
	if err != nil {
		return nil, "", err
	}
	return body, resp.Header.Get("Content-Type"), nil
}

func (r *Registry) blob(ctx context.Context, image, digest string) ([]byte, error) {
	_, body, err := r.do(ctx, http.MethodGet, r.url(r.Prefix+image+"/blobs/"+digest), pullScope(r.Prefix+image), nil, nil)
	if err != nil {
		return nil, err
	}
	if digestOf(body) != digest {
		return nil, fmt.Errorf("blob %s: content does not match its digest", digest)
	}
	return body, nil
}

func (r *Registry) hasBlob(ctx context.Context, image, digest string) bool {
	_, _, err := r.do(ctx, http.MethodHead, r.url(r.Prefix+image+"/blobs/"+digest), pushScope(r.Prefix+image), nil, nil)
	return err == nil
}

func (r *Registry) pushBlob(ctx context.Context, image, digest string, data []byte) error {
	u := r.url(r.Prefix+image+"/blobs/uploads/") + "?digest=" + url.QueryEscape(digest)
	_, _, err := r.do(ctx, http.MethodPost, u, pushScope(r.Prefix+image), http.Header{"Content-Type": {"application/octet-stream"}}, data)
	return err
}

func (r *Registry) pushManifest(ctx context.Context, image, ref, mediaType string, data []byte) error {
	_, _, err := r.do(ctx, http.MethodPut, r.url(r.Prefix+image+"/manifests/"+ref), pushScope(r.Prefix+image), http.Header{"Content-Type": {mediaType}}, data)
	return err
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type ociManifest struct {
	MediaType string `json:"mediaType"`
	Config    *struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest string   `json:"digest"`
		URLs   []string `json:"urls"`
	} `json:"layers"`
	Manifests []struct {
		Digest    string `json:"digest"`
		MediaType string `json:"mediaType"`
	} `json:"manifests"`
}

// CopyImage copies image:tag (every platform of a multi-platform image) from src to dst.
// It returns the number of blobs uploaded.
func CopyImage(ctx context.Context, src, dst *Registry, image, tag string) (int, error) {
	return copyManifest(ctx, src, dst, image, tag, tag, 0)
}

func copyManifest(ctx context.Context, src, dst *Registry, image, srcRef, dstRef string, depth int) (int, error) {
	if depth > 2 {
		return 0, fmt.Errorf("%s: manifest nesting too deep", image)
	}
	raw, ctype, err := src.manifest(ctx, image, srcRef)
	if err != nil {
		return 0, err
	}
	var m ociManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0, fmt.Errorf("%s:%s: bad manifest: %w", image, srcRef, err)
	}
	mediaType := firstNonEmpty(m.MediaType, strings.TrimSpace(strings.Split(ctype, ";")[0]))
	if strings.Contains(mediaType, "v1+prettyjws") || mediaType == "application/vnd.docker.distribution.manifest.v1+json" {
		return 0, fmt.Errorf("%s:%s: schema 1 manifests are not supported", image, srcRef)
	}
	pushed := 0
	if len(m.Manifests) > 0 {
		for _, child := range m.Manifests {
			n, err := copyManifest(ctx, src, dst, image, child.Digest, child.Digest, depth+1)
			if err != nil {
				return pushed, err
			}
			pushed += n
		}
	} else {
		var digests []string
		if m.Config != nil && m.Config.Digest != "" {
			digests = append(digests, m.Config.Digest)
		}
		for _, l := range m.Layers {
			if len(l.URLs) == 0 { // foreign layers stay where they are
				digests = append(digests, l.Digest)
			}
		}
		for _, d := range digests {
			if dst.hasBlob(ctx, image, d) {
				continue
			}
			data, err := src.blob(ctx, image, d)
			if err != nil {
				return pushed, err
			}
			if err := dst.pushBlob(ctx, image, d, data); err != nil {
				return pushed, err
			}
			pushed++
		}
	}
	return pushed, dst.pushManifest(ctx, image, dstRef, mediaType, raw)
}
