// Package migrate copies packages from Artifactory or Nexus into SecureStor.
package migrate

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Item is one file in a source repository.
type Item struct {
	Path        string // repository-relative, no leading slash
	Size        int64
	SHA1        string
	SHA256      string
	DownloadURL string
}

// Source lists and downloads the files of one repository.
type Source interface {
	List(ctx context.Context, fn func(Item) error) error
	Fetch(ctx context.Context, it Item) ([]byte, error)
}

// Credentials for a remote service: a bearer token, or a user and password.
type Credentials struct {
	User, Password, Token string
}

func (c Credentials) apply(r *http.Request) {
	switch {
	case c.Token != "":
		r.Header.Set("Authorization", "Bearer "+c.Token)
	case c.User != "" || c.Password != "":
		r.SetBasicAuth(c.User, c.Password)
	}
}

// Client is an HTTP client with credentials, retries and a download size limit.
type Client struct {
	HTTP     *http.Client
	Creds    Credentials
	MaxBytes int64
	Retries  int
}

// StatusError is returned for a non-2xx response.
type StatusError struct {
	Method, URL string
	Code        int
	Body        string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d %s", e.Method, redactURL(e.URL), e.Code, strings.TrimSpace(e.Body))
}

// IsStatus reports whether err is a StatusError with one of the codes.
func IsStatus(err error, codes ...int) bool {
	var se *StatusError
	if !errors.As(err, &se) {
		return false
	}
	for _, c := range codes {
		if se.Code == c {
			return true
		}
	}
	return false
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// Do sends a request built by mk (called again for each retry), applies the
// credentials unless the request already carries Authorization, and returns
// the response body of a 2xx response.
func (c *Client) Do(ctx context.Context, mk func() (*http.Request, error)) (*http.Response, []byte, error) {
	attempts := c.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(time.Duration(i*i) * time.Second):
			}
		}
		req, err := mk()
		if err != nil {
			return nil, nil, err
		}
		req = req.WithContext(ctx)
		if req.Header.Get("Authorization") == "" {
			c.Creds.apply(req)
		}
		resp, body, err := c.roundTrip(req)
		if err == nil {
			return resp, body, nil
		}
		lastErr = err
		var se *StatusError
		if errors.As(err, &se) && se.Code < 500 && se.Code != http.StatusTooManyRequests {
			return resp, body, err // client errors are not retried
		}
	}
	return nil, nil, lastErr
}

func (c *Client) roundTrip(req *http.Request) (*http.Response, []byte, error) {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	limit := c.MaxBytes
	if limit <= 0 {
		limit = 4 << 30
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp, nil, err
	}
	if int64(len(body)) > limit {
		return resp, nil, fmt.Errorf("%s %s: response larger than %d bytes", req.Method, redactURL(req.URL.String()), limit)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := string(body)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return resp, body, &StatusError{Method: req.Method, URL: req.URL.String(), Code: resp.StatusCode, Body: msg}
	}
	return resp, body, nil
}

func (c *Client) get(ctx context.Context, u string) ([]byte, error) {
	_, body, err := c.Do(ctx, func() (*http.Request, error) { return http.NewRequest(http.MethodGet, u, nil) })
	return body, err
}

// verify checks downloaded data against the checksums the source reported.
func verify(it Item, data []byte) error {
	if it.SHA256 != "" {
		sum := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), it.SHA256) {
			return fmt.Errorf("%s: sha256 mismatch after download", it.Path)
		}
	} else if it.SHA1 != "" {
		sum := sha1.Sum(data)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), it.SHA1) {
			return fmt.Errorf("%s: sha1 mismatch after download", it.Path)
		}
	}
	if it.Size > 0 && int64(len(data)) != it.Size {
		return fmt.Errorf("%s: size %d, source reported %d", it.Path, len(data), it.Size)
	}
	return nil
}

func fetchVerified(ctx context.Context, c *Client, it Item) ([]byte, error) {
	data, err := c.get(ctx, it.DownloadURL)
	if err != nil {
		return nil, err
	}
	return data, verify(it, data)
}

// --- Artifactory ----------------------------------------------------------

// Artifactory lists a repository with the storage API.
type Artifactory struct {
	BaseURL string // e.g. https://acme.jfrog.io/artifactory
	Repo    string
	Client  *Client
}

// List implements Source.
func (a *Artifactory) List(ctx context.Context, fn func(Item) error) error {
	base := strings.TrimRight(a.BaseURL, "/")
	body, err := a.Client.get(ctx, fmt.Sprintf("%s/api/storage/%s?list&deep=1&listFolders=0", base, url.PathEscape(a.Repo)))
	if err != nil {
		return fmt.Errorf("list Artifactory repository %s: %w", a.Repo, err)
	}
	var listing struct {
		Files []struct {
			URI    string `json:"uri"`
			Size   int64  `json:"size"`
			Folder bool   `json:"folder"`
			SHA1   string `json:"sha1"`
			SHA2   string `json:"sha2"`
		} `json:"files"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		return fmt.Errorf("parse Artifactory listing: %w", err)
	}
	for _, f := range listing.Files {
		if f.Folder {
			continue
		}
		p := strings.TrimPrefix(f.URI, "/")
		if p == "" || strings.HasPrefix(p, ".") || strings.Contains(p, "/.") {
			continue // .npm, .pypi and other metadata folders
		}
		it := Item{Path: p, Size: f.Size, SHA1: f.SHA1, SHA256: f.SHA2,
			DownloadURL: fmt.Sprintf("%s/%s/%s", base, url.PathEscape(a.Repo), escapePath(p))}
		if err := fn(it); err != nil {
			return err
		}
	}
	return nil
}

// Fetch implements Source.
func (a *Artifactory) Fetch(ctx context.Context, it Item) ([]byte, error) {
	return fetchVerified(ctx, a.Client, it)
}

// --- Nexus ------------------------------------------------------------------

// Nexus lists a Nexus Repository 3 repository with the assets API.
type Nexus struct {
	BaseURL string // e.g. https://nexus.acme.com
	Repo    string
	Client  *Client
}

// List implements Source.
func (n *Nexus) List(ctx context.Context, fn func(Item) error) error {
	base := strings.TrimRight(n.BaseURL, "/")
	token := ""
	for {
		q := url.Values{"repository": {n.Repo}}
		if token != "" {
			q.Set("continuationToken", token)
		}
		body, err := n.Client.get(ctx, base+"/service/rest/v1/assets?"+q.Encode())
		if err != nil {
			return fmt.Errorf("list Nexus repository %s: %w", n.Repo, err)
		}
		var page struct {
			Items []struct {
				DownloadURL string `json:"downloadUrl"`
				Path        string `json:"path"`
				FileSize    int64  `json:"fileSize"`
				Checksum    struct {
					SHA1   string `json:"sha1"`
					SHA256 string `json:"sha256"`
				} `json:"checksum"`
			} `json:"items"`
			ContinuationToken string `json:"continuationToken"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return fmt.Errorf("parse Nexus assets: %w", err)
		}
		for _, a := range page.Items {
			p := strings.TrimPrefix(a.Path, "/")
			if p == "" || a.DownloadURL == "" {
				continue
			}
			if err := fn(Item{Path: p, Size: a.FileSize, SHA1: a.Checksum.SHA1, SHA256: a.Checksum.SHA256, DownloadURL: a.DownloadURL}); err != nil {
				return err
			}
		}
		if page.ContinuationToken == "" {
			return nil
		}
		token = page.ContinuationToken
	}
}

// Fetch implements Source. Credentials are only sent to the configured host.
func (n *Nexus) Fetch(ctx context.Context, it Item) ([]byte, error) {
	if !sameOrigin(n.BaseURL, it.DownloadURL) {
		return nil, fmt.Errorf("%s: download URL %s is not on %s (set the base URL Nexus uses for links)", it.Path, redactURL(it.DownloadURL), n.BaseURL)
	}
	return fetchVerified(ctx, n.Client, it)
}

func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}
