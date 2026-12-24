package vulndb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errNotFound = errors.New("not found")

// source reads files of an OSV export: <ecosystem>/all.zip,
// <ecosystem>/modified_id.csv and <ecosystem>/<id>.json.
type source interface {
	open(ctx context.Context, name string) (io.ReadCloser, error)
}

func newSource(location string) source {
	if strings.HasPrefix(location, "https://") || strings.HasPrefix(location, "http://") {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.ResponseHeaderTimeout = time.Minute
		return httpSource{base: strings.TrimRight(location, "/"), client: &http.Client{Transport: transport}}
	}
	if u, err := url.Parse(location); err == nil && u.Scheme == "file" {
		location = u.Path
	}
	return dirSource(location)
}

type dirSource string

func (d dirSource) open(_ context.Context, name string) (io.ReadCloser, error) {
	f, err := os.Open(filepath.Join(string(d), filepath.FromSlash(name)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", name, errNotFound)
	}
	return f, err
}

type httpSource struct {
	base   string
	client *http.Client
}

func (h httpSource) open(ctx context.Context, name string) (io.ReadCloser, error) {
	for try := 1; ; try++ {
		body, retry, err := h.get(ctx, name)
		if err == nil || !retry || try == 3 {
			return body, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(try) * 2 * time.Second):
		}
	}
}

// get's errors name the file, never the URL: a mirror's can hold a password.
func (h httpSource) get(ctx context.Context, name string) (_ io.ReadCloser, retry bool, _ error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.base+"/"+name, nil)
	if err != nil {
		return nil, false, errors.New("VULNDB_SOURCE_URL is not a valid URL")
	}
	resp, err := h.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, true, fmt.Errorf("download %s: %w", name, err)
	}
	if resp.StatusCode == http.StatusOK {
		return resp.Body, false, nil
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, fmt.Errorf("%s: %w", name, errNotFound)
	}
	return nil, resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests, fmt.Errorf("download %s: %s", name, resp.Status)
}
