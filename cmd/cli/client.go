package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// client talks to the SecureStor REST API with an API key.
type client struct {
	base   string // e.g. https://securestor.example.com/api/v1
	apiKey string
	tenant string
	http   *http.Client
}

func newClient(server, apiKey, tenant string) (*client, error) {
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if server == "" {
		return nil, fmt.Errorf("set --server or SECURESTOR_URL")
	}
	if strings.TrimSpace(apiKey) == "" {
		return nil, fmt.Errorf("set --api-key or SECURESTOR_API_KEY, or run in a CI job that can issue identity tokens (see `securestor-cli ci login --help`)")
	}
	if _, err := url.ParseRequestURI(server); err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}
	if !strings.HasSuffix(server, "/api/v1") {
		server += "/api/v1"
	}
	return &client{base: server, apiKey: apiKey, tenant: tenant, http: &http.Client{Timeout: 0}}, nil
}

// apiError is a non-2xx answer.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message) }

func (c *client) do(method, path string, body io.Reader, contentType string, out interface{}) error {
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "securestor-cli/"+version)
	if c.tenant != "" {
		req.Header.Set("X-Tenant-ID", c.tenant)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	timeout := 60 * time.Second
	if method == http.MethodPost && strings.HasSuffix(path, "/upload") {
		timeout = 0 // large uploads
	}
	httpClient := *c.http
	httpClient.Timeout = timeout
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(data, &e)
		msg := e.Error
		if msg == "" {
			msg = e.Message
		}
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return &apiError{Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return nil
	}
	if raw, ok := out.(*json.RawMessage); ok {
		*raw = append((*raw)[:0], data...)
		return nil
	}
	return json.Unmarshal(data, out)
}

func (c *client) getJSON(path string, out interface{}) error {
	return c.do(http.MethodGet, path, nil, "", out)
}

func (c *client) sendJSON(method, path string, payload []byte, out interface{}) error {
	return c.do(method, path, bytes.NewReader(payload), "application/json", out)
}

// repositoryID resolves a repository name (or passes an ID through).
func (c *client) repositoryID(nameOrID string) (string, error) {
	var raw json.RawMessage
	if err := c.getJSON("/repositories?limit=1000", &raw); err != nil {
		return "", fmt.Errorf("list repositories: %w", err)
	}
	repos, err := decodeRepositoryList(raw)
	if err != nil {
		return "", fmt.Errorf("list repositories: %w", err)
	}
	for _, r := range repos {
		if r.Name == nameOrID || r.ID == nameOrID {
			return r.ID, nil
		}
	}
	return "", fmt.Errorf("repository %q not found", nameOrID)
}

type repositoryRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// decodeRepositoryList reads GET /repositories: a JSON array, or an object
// with a "repositories" array (as /repositories/stats answers).
func decodeRepositoryList(raw json.RawMessage) ([]repositoryRef, error) {
	var list []repositoryRef
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	var wrapped struct {
		Repositories []repositoryRef `json:"repositories"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, errors.New("unexpected answer from the server (not a list of repositories)")
	}
	return wrapped.Repositories, nil
}

// upload streams a file to POST /artifacts/upload.
// upload sends the file with the form fields and, from files, any extra
// parts (form field name to local path; empty paths are skipped).
func (c *client) upload(path string, fields map[string]string, files map[string]string) (map[string]interface{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	extra := map[string][]byte{}
	for field, p := range files {
		if p == "" {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		extra[field] = b
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		var werr error
		defer func() { pw.CloseWithError(werr) }()
		for k, v := range fields {
			if v == "" {
				continue
			}
			if werr = mw.WriteField(k, v); werr != nil {
				return
			}
		}
		for field, b := range extra {
			part, err := mw.CreateFormFile(field, field)
			if err != nil {
				werr = err
				return
			}
			if _, werr = part.Write(b); werr != nil {
				return
			}
		}
		part, err := mw.CreateFormFile("file", filepath.Base(path))
		if err != nil {
			werr = err
			return
		}
		if _, werr = io.Copy(part, f); werr != nil {
			return
		}
		werr = mw.Close()
	}()
	var out map[string]interface{}
	err = c.do(http.MethodPost, "/artifacts/upload", pr, mw.FormDataContentType(), &out)
	return out, err
}

// resolveArtifact returns the artifact's ID, looking it up by repository,
// name and version when no ID is given.
func (c *client) resolveArtifact(ref artifactRef) (string, error) {
	q, err := ref.query()
	if err != nil {
		return "", err
	}
	if ref.id != "" {
		return ref.id, nil
	}
	var res checkResult
	if err := c.getJSON("/policy/check?"+q.Encode(), &res); err != nil {
		return "", fmt.Errorf("find %s %s in %s: %w", ref.name, ref.version, ref.repo, err)
	}
	if res.Artifact.ID == "" {
		return "", fmt.Errorf("find %s %s in %s: no such artifact", ref.name, ref.version, ref.repo)
	}
	return res.Artifact.ID, nil
}
