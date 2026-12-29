//go:build unix

package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/leaked"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
)

// errJobGone means the server no longer wants the job from this worker.
var errJobGone = errors.New("the server no longer wants the job")

// client talks to every server behind the configured name. Each server holds
// the jobs of its own scans, so a worker visits all of them.
type client struct {
	c   *Config
	tls *tls.Config

	mu        sync.Mutex
	endpoints map[string]*endpoint
	order     []*endpoint
	resolved  time.Time
	problem   string
	logged    time.Time
}

// endpoint is one server.
type endpoint struct {
	base  string
	token string
	http  *http.Client
}

func newClient(c *Config) (*client, error) {
	cl := &client{c: c, tls: &tls.Config{MinVersion: tls.VersionTLS12}, endpoints: map[string]*endpoint{}}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("SCAN_WORKER_CA: %w", err)
		}
		if err := leaked.Certificates(pem); err != nil {
			return nil, fmt.Errorf("SCAN_WORKER_CA: %w", err)
		}
		cl.tls.RootCAs = x509.NewCertPool()
		if !cl.tls.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("SCAN_WORKER_CA holds no certificate")
		}
	}
	return cl, nil
}

// servers resolves the server's name to its addresses, now and then.
func (cl *client) servers(ctx context.Context) ([]*endpoint, error) {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if len(cl.order) > 0 && time.Since(cl.resolved) < scanworker.HelloEvery {
		return cl.order, nil
	}
	port := cl.c.Server.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[cl.c.Server.Scheme]
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(rctx, cl.c.Server.Hostname())
	if err != nil {
		if len(cl.order) > 0 {
			return cl.order, nil // keep using the known ones
		}
		return nil, fmt.Errorf("find the server: %w", err)
	}
	if len(addrs) > 1 && net.ParseIP(cl.c.Server.Hostname()) == nil && cl.c.Server.Hostname() == "localhost" {
		addrs = []string{"127.0.0.1"} // the same server twice
	}
	sort.Strings(addrs)
	known := map[string]*endpoint{}
	cl.order = nil
	for _, ip := range addrs {
		addr := net.JoinHostPort(ip, port)
		e := cl.endpoints[addr]
		if e == nil {
			dialer := &net.Dialer{Timeout: 10 * time.Second}
			e = &endpoint{base: strings.TrimSuffix(cl.c.Server.String(), "/"), token: cl.c.Token, http: &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Transport: &http.Transport{
					// The name stays in the URL for the certificate check. No
					// proxy: the server is on the internal network.
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return dialer.DialContext(ctx, network, addr)
					},
					TLSClientConfig: cl.tls, TLSHandshakeTimeout: 10 * time.Second,
					ResponseHeaderTimeout: 60 * time.Second, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 16,
				}}}
		}
		known[addr] = e
		cl.order = append(cl.order, e)
	}
	cl.endpoints, cl.resolved = known, time.Now()
	return cl.order, nil
}

func (cl *client) hello(ctx context.Context, h scanworker.Hello) {
	servers, err := cl.servers(ctx)
	if err != nil {
		cl.logProblem("report to the server", err)
		return
	}
	var wg sync.WaitGroup
	for _, e := range servers {
		spawn(&wg, func() {
			hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if err := e.call(hctx, "hello", e.token, h, nil); err != nil && ctx.Err() == nil {
				cl.logProblem("report to the server", err)
			}
		})
	}
	wg.Wait()
}

// claim asks the n-th server for a job. With several servers it waits only
// briefly at each.
func (cl *client) claim(ctx context.Context, n int) (*endpoint, *scanworker.Offer, error) {
	servers, err := cl.servers(ctx)
	if err != nil {
		return nil, nil, err
	}
	wait := 20 * time.Second
	if len(servers) > 1 {
		wait = time.Second
	}
	e := servers[n%len(servers)]
	cctx, cancel := context.WithTimeout(ctx, wait+15*time.Second)
	defer cancel()
	var offer scanworker.Offer
	if err := e.call(cctx, "claim", e.token, scanworker.ClaimRequest{WorkerID: cl.c.ID, WaitMS: wait.Milliseconds()}, &offer); err != nil {
		return nil, nil, err
	}
	if offer.ID == "" {
		return nil, nil, nil
	}
	if offer.Job == nil {
		return nil, nil, errors.New("the server sent an incomplete job")
	}
	return e, &offer, nil
}

// logProblem logs a problem with the server, but not over and over.
func (cl *client) logProblem(what string, err error) {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if text := err.Error(); text != cl.problem || time.Since(cl.logged) > time.Minute {
		slog.Error("cannot "+what, "component", "scan-worker", "error", err)
		cl.problem, cl.logged = text, time.Now()
	}
}

func (e *endpoint) call(ctx context.Context, path, token string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.base+"/worker/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.do(req, token)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode == http.StatusOK {
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
	}
	return nil
}

// do sends a request and turns every refusal into an error.
func (e *endpoint) do(req *http.Request, token string) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 300 {
		return resp, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusGone {
		return nil, errJobGone
	}
	text, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	return nil, fmt.Errorf("the server answered %d: %s", resp.StatusCode, strings.TrimSpace(string(text)))
}

func (e *endpoint) fetch(ctx context.Context, offer *scanworker.Offer, n int, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/worker/v1/jobs/%s/files/%d", e.base, offer.ID, n), nil)
	if err != nil {
		return err
	}
	resp, err := e.do(req, offer.Token)
	if err != nil {
		return fmt.Errorf("fetch the artifact: %w", err)
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	size, err := io.Copy(f, resp.Body)
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("fetch the artifact: %w", err)
	}
	if want := offer.Files[n].Size; size != want {
		return fmt.Errorf("fetch the artifact: got %d of %d bytes", size, want)
	}
	return nil
}

func (e *endpoint) renew(ctx context.Context, offer *scanworker.Offer) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return e.call(ctx, "jobs/"+offer.ID+"/renew", offer.Token, struct{}{}, nil)
}

func (e *endpoint) release(offer *scanworker.Offer) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.call(ctx, "jobs/"+offer.ID+"/release", offer.Token, struct{}{}, nil)
}

// result delivers a result, trying again after a short interruption.
func (e *endpoint) result(offer *scanworker.Offer, res *scanner.JobResult) error {
	var err error
	for attempt := range 4 {
		time.Sleep(time.Duration(attempt) * 2 * time.Second)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		err = e.call(ctx, "jobs/"+offer.ID+"/result", offer.Token, res, nil)
		cancel()
		if err == nil || errors.Is(err, errJobGone) {
			return err
		}
	}
	return err
}
