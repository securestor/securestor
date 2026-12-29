// Command stress-test puts a running SecureStor under load: it creates
// repositories of every type, publishes artifacts to them the way each package
// manager does, reads a share of them back to compare the content, and removes
// the repositories again. Meanwhile it measures how fast the web interface and
// the API answer: before the load, in each stage, and after it.
//
//	export SECURESTOR_TOKEN='<key_id>:<secret>'   # of an artifact admin or admin
//	go run ./cmd/stress-test
//	go run ./cmd/stress-test -uploads 500 -workers 5,20,50 -sizes 4KB,1MB
//
// Each number in -workers is a stage of its own, so the report shows from
// which load on the server slows down or fails. Every upload is also scanned
// by the server: a large run keeps its scanners busy after the test ends.
//
// It exits with 1 if an upload, a comparison, a request of the web interface
// or the clean-up failed.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"
)

type repository struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

type options struct {
	url         string
	types       []packageType
	perType     int
	uploads     int
	workers     []int
	sizes       []int
	verify      float64
	probe       time.Duration
	keep        bool
	timeout     time.Duration
	allowRemote bool
	seed        int64
}

func main() {
	opts, err := parseOptions()
	if err != nil {
		fmt.Fprintln(os.Stderr, "stress-test:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts, os.Getenv("SECURESTOR_TOKEN")); err != nil {
		fmt.Fprintln(os.Stderr, "\nFAILED:", err)
		os.Exit(1)
	}
	fmt.Println("\nPASSED")
}

func parseOptions() (options, error) {
	var o options
	var all []string
	for _, t := range packageTypes {
		all = append(all, t.name)
	}
	types := flag.String("types", strings.Join(all, ","), "repository types to test")
	workers := flag.String("workers", "5,20", "parallel uploads; each number is a stage of its own")
	sizes := flag.String("sizes", "4KB,64KB,1MB", "payload sizes, used in turn")
	flag.StringVar(&o.url, "url", "https://localhost:8443", "address of SecureStor")
	flag.IntVar(&o.perType, "repos", 1, "repositories per type")
	flag.IntVar(&o.uploads, "uploads", 150, "artifacts to publish in each stage, spread over all repositories")
	flag.Float64Var(&o.verify, "verify", 0.2, "share of the uploads to download and compare, 0 to 1")
	flag.DurationVar(&o.probe, "probe", time.Second, "how often to measure the web interface and the API; 0 turns it off")
	flag.BoolVar(&o.keep, "keep", false, "keep the repositories instead of deleting them")
	flag.DurationVar(&o.timeout, "timeout", 60*time.Second, "limit for one request")
	flag.BoolVar(&o.allowRemote, "allow-remote", false, "allow a server that is not on this computer")
	flag.Int64Var(&o.seed, "seed", 1, "seed of the random payloads")
	flag.Parse()

	for _, name := range strings.Split(*types, ",") {
		t, ok := findType(strings.TrimSpace(name))
		if !ok {
			return o, fmt.Errorf("unknown type %q; known: %s", name, strings.Join(all, ", "))
		}
		o.types = append(o.types, t)
	}
	for _, s := range strings.Split(*workers, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 1 {
			return o, fmt.Errorf("-workers: %q is not a positive number", s)
		}
		o.workers = append(o.workers, n)
	}
	for _, s := range strings.Split(*sizes, ",") {
		n, err := parseSize(s)
		if err != nil {
			return o, err
		}
		o.sizes = append(o.sizes, n)
	}
	if o.perType < 1 || o.uploads < 1 || o.verify < 0 || o.verify > 1 || o.probe < 0 {
		return o, errors.New("-repos and -uploads must be at least 1, -verify between 0 and 1, and -probe not negative")
	}
	u, err := url.Parse(o.url)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return o, fmt.Errorf("-url: %q is not an http or https address", o.url)
	}
	o.url = strings.TrimSuffix(o.url, "/")
	if !isLocal(u.Hostname()) && !o.allowRemote {
		return o, fmt.Errorf("%s is not this computer; add -allow-remote if you may put it under load", u.Hostname())
	}
	return o, nil
}

func parseSize(s string) (int, error) {
	number, unit := strings.ToUpper(strings.TrimSpace(s)), 1
	for _, u := range []struct {
		suffix string
		bytes  int
	}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"B", 1}} {
		if rest, ok := strings.CutSuffix(number, u.suffix); ok {
			number, unit = rest, u.bytes
			break
		}
	}
	n, err := strconv.Atoi(number)
	if err != nil || n < 1 || n > (256<<20)/unit {
		return 0, fmt.Errorf("-sizes: %q is not a size between 1B and 256MB", s)
	}
	return n * unit, nil
}

func isLocal(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

type client struct {
	base, token string
	http        *http.Client
	throttled   atomic.Int64
}

func newClient(o options, token string) *client {
	u, _ := url.Parse(o.url)
	most := slices.Max(o.workers)
	return &client{base: o.url, token: token, http: &http.Client{
		Timeout: o.timeout,
		Transport: &http.Transport{
			MaxIdleConns: most, MaxIdleConnsPerHost: most,
			// The local bundle signs its own certificate
			TLSClientConfig: &tls.Config{InsecureSkipVerify: isLocal(u.Hostname())}, //nolint:gosec // loopback only
		},
	}}
}

// statusError is an answer other than 2xx.
type statusError struct {
	request string
	status  int
	body    string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("%s: %d %s", e.request, e.status, e.body)
}

const maxThrottleRetries = 8

// do sends a request and returns the answer and how long the server took. It
// repeats a request the rate limit refused; that waiting is not counted.
func (c *client) do(ctx context.Context, r request) ([]byte, time.Duration, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, r.method, c.base+r.path, bytes.NewReader(r.body))
		if err != nil {
			return nil, 0, err
		}
		for k, v := range r.headers {
			req.Header.Set(k, v)
		}
		if strings.HasPrefix(r.path, "/api/") || strings.HasPrefix(r.path, "/conan/") {
			req.Header.Set("Authorization", "Bearer "+c.token)
		} else if strings.HasPrefix(r.path, "/cargo/") {
			req.Header.Set("Authorization", c.token) // as cargo sends it
		} else {
			req.SetBasicAuth("stress-test", c.token)
		}
		start := time.Now()
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, time.Since(start), err
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		took := time.Since(start)
		if err != nil {
			return nil, took, err
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < maxThrottleRetries {
			c.throttled.Add(1)
			wait := time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
				wait = min(time.Duration(s)*time.Second, 15*time.Second)
			}
			select {
			case <-ctx.Done():
				return nil, took, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			text := strings.Join(strings.Fields(string(body)), " ")
			return body, took, &statusError{r.method + " " + r.path, resp.StatusCode, text[:min(len(text), 200)]}
		}
		return body, took, nil
	}
}

func (c *client) createRepository(ctx context.Context, name, typ string) (repository, error) {
	body, _ := json.Marshal(map[string]string{"name": name, "type": typ, "repository_type": "local", "description": "Stress test; can be deleted"})
	answer, _, err := c.do(ctx, request{http.MethodPost, "/api/v1/repositories", body, map[string]string{"Content-Type": "application/json"}})
	if err != nil {
		return repository{}, err
	}
	var created struct{ Repository repository }
	if err := json.Unmarshal(answer, &created); err != nil || created.Repository.ID == "" {
		return repository{}, fmt.Errorf("creating %s: no repository ID in the answer", name)
	}
	return repository{created.Repository.ID, name, typ}, nil
}

// counters are the results of one repository type, or of one stage.
type counters struct {
	uploads, failed, verified, blocked, corrupt int
	bytes                                       int64
	times                                       []time.Duration
}

func (t *counters) add(o counters) {
	t.uploads += o.uploads
	t.failed += o.failed
	t.verified += o.verified
	t.blocked += o.blocked
	t.corrupt += o.corrupt
	t.bytes += o.bytes
	t.times = append(t.times, o.times...)
}

// percentile sorts times.
func percentile(times []time.Duration, p float64) time.Duration {
	if len(times) == 0 {
		return 0
	}
	slices.Sort(times)
	return times[min(int(p*float64(len(times))), len(times)-1)]
}

type results struct {
	mu     sync.Mutex
	byType map[string]*counters
	stage  counters
	errors map[string]int
}

func (r *results) record(typ string, c counters, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byType[typ] == nil {
		r.byType[typ] = &counters{}
	}
	r.byType[typ].add(c)
	r.stage.add(c)
	if err != nil {
		r.errors[typ+": "+summary(err)]++
	}
}

// summary leaves out what differs between failures of the same kind.
func summary(err error) string {
	var s *statusError
	if errors.As(err, &s) {
		return fmt.Sprintf("%d %s", s.status, s.body)
	}
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err.Error()
	}
	return err.Error()
}

func run(ctx context.Context, o options, token string) (err error) {
	if token == "" {
		return errors.New("set SECURESTOR_TOKEN to an API key (<key_id>:<secret>) of an artifact admin or admin")
	}
	c := newClient(o, token)
	if _, _, err := c.do(ctx, request{method: http.MethodGet, path: "/api/v1/repositories"}); err != nil {
		return fmt.Errorf("cannot use %s with this key: %w", o.url, err)
	}

	runName := fmt.Sprintf("stress-%d", time.Now().Unix())
	var repos []repository
	res := &results{byType: map[string]*counters{}, errors: map[string]int{}}
	defer func() {
		if cleanupErr := cleanUp(c, repos, o.keep); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()

	fmt.Printf("Server %s, run %s\n\n", o.url, runName)
	start := time.Now()
	for _, t := range o.types {
		for i := range o.perType {
			repo, err := c.createRepository(ctx, fmt.Sprintf("%s-%s-%d", runName, t.name, i+1), t.name)
			if err != nil {
				var refused *statusError
				if errors.As(err, &refused) && refused.status == http.StatusBadRequest {
					fmt.Printf("Skipped %s: this server refuses the type (%s)\n", t.name, refused.body)
					break
				}
				return fmt.Errorf("creating a %s repository: %w", t.name, err)
			}
			repos = append(repos, repo)
		}
	}
	if len(repos) == 0 {
		return errors.New("no repository could be created")
	}
	fmt.Printf("Created %d repositories in %s\n\n", len(repos), time.Since(start).Round(time.Millisecond))

	mon := newMonitor(c, o.probe)
	if o.probe > 0 {
		mon.check(ctx)
		mon.rest(ctx, "no load")
	}
	stages := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(stages, "workers\tuploads\tfailed\tuploads/s\tMB/s\tp50\tp95\tp99\tmax\trate-limited\t")
	next := 0
	for _, workers := range o.workers {
		res.stage = counters{}
		before, start := c.throttled.Load(), time.Now()
		stop := func() {}
		if o.probe > 0 {
			stop = mon.during(ctx, fmt.Sprintf("%d workers", workers))
		}
		stage(ctx, c, o, repos, res, workers, next)
		took := time.Since(start).Seconds()
		stop()
		next += o.uploads
		s := &res.stage
		fmt.Fprintf(stages, "%d\t%d\t%d\t%.1f\t%.1f\t%s\t%s\t%s\t%s\t%d\t\n", workers, s.uploads, s.failed,
			float64(s.uploads-s.failed)/took, float64(s.bytes)/took/(1<<20),
			ms(percentile(s.times, .5)), ms(percentile(s.times, .95)), ms(percentile(s.times, .99)), ms(percentile(s.times, 1)), c.throttled.Load()-before)
		if ctx.Err() != nil {
			break
		}
	}
	if o.probe > 0 && ctx.Err() == nil {
		mon.rest(ctx, "after")
	}
	stages.Flush()
	probeErr := mon.report()
	return errors.Join(report(ctx, o, res), probeErr)
}

// stage publishes o.uploads artifacts, numbered from first, with the given
// number of workers.
func stage(ctx context.Context, c *client, o options, repos []repository, res *results, workers, first int) {
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				one(ctx, c, o, repos[n%len(repos)], n, len(repos), res)
			}
		}()
	}
feed:
	for n := first; n < first+o.uploads; n++ {
		select {
		case jobs <- n:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
}

// one publishes artifact n and perhaps reads it back.
func one(ctx context.Context, c *client, o options, repo repository, n, repos int, res *results) {
	t, _ := findType(repo.Type)
	rng := rand.New(rand.NewSource(o.seed + int64(n))) //nolint:gosec // test data
	inRepo := n / repos
	// By the number within the repository, so that every type gets every size
	u := t.build(repo, inRepo, randomPayload(rng, o.sizes[inRepo%len(o.sizes)]))

	result := counters{uploads: 1}
	var took time.Duration
	for _, r := range u.requests {
		answer, d, err := c.do(ctx, r)
		took += d
		if err != nil {
			if ctx.Err() != nil {
				return // interrupted: says nothing about the server
			}
			result.failed = 1
			res.record(repo.Type, result, err)
			return
		}
		result.bytes += int64(len(r.body))
		if u.download == "" {
			var created struct{ ID string }
			if err := json.Unmarshal(answer, &created); err != nil || created.ID == "" {
				result.failed = 1
				res.record(repo.Type, result, errors.New("the answer names no artifact ID"))
				return
			}
			u.download = "/api/v1/artifacts/" + created.ID + "/download"
		}
	}
	result.times = []time.Duration{took}

	var problem error
	if rng.Float64() < o.verify {
		got, _, err := c.do(ctx, request{method: http.MethodGet, path: u.download})
		var refused *statusError
		switch {
		case ctx.Err() != nil:
		case errors.As(err, &refused) && refused.status == http.StatusForbidden:
			result.blocked = 1 // the download policy, for example until the scan is done
		case err != nil:
			result.corrupt, problem = 1, fmt.Errorf("reading back: %w", err)
		case u.content != nil && !bytes.Equal(got, u.content):
			result.corrupt, problem = 1, errors.New("the download differs from the upload")
		default:
			result.verified = 1
		}
	}
	res.record(repo.Type, result, problem)
}

func ms(d time.Duration) string { return fmt.Sprintf("%dms", d.Milliseconds()) }

func report(ctx context.Context, o options, res *results) error {
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "type\tuploads\tfailed\tp50\tp95\tread back\tblocked by policy\twrong\t")
	var total counters
	for _, t := range o.types {
		c := res.byType[t.name]
		if c == nil {
			continue
		}
		total.add(*c)
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\t%d\t%d\t%d\t\n", t.name, c.uploads, c.failed,
			ms(percentile(c.times, .5)), ms(percentile(c.times, .95)), c.verified, c.blocked, c.corrupt)
	}
	w.Flush()
	if len(res.errors) > 0 {
		fmt.Println("\nErrors:")
		texts := make([]string, 0, len(res.errors))
		for text := range res.errors {
			texts = append(texts, text)
		}
		slices.SortFunc(texts, func(a, b string) int { return res.errors[b] - res.errors[a] })
		for _, text := range texts[:min(len(texts), 20)] {
			fmt.Printf("  %dx %s\n", res.errors[text], text)
		}
	}
	switch {
	case ctx.Err() != nil:
		return errors.New("interrupted")
	case total.failed > 0 || total.corrupt > 0:
		return fmt.Errorf("%d of %d uploads failed, %d could not be read back correctly", total.failed, total.uploads, total.corrupt)
	}
	return nil
}

// cleanUp deletes the repositories this run created, by their IDs. It has its
// own context: it must also work after Ctrl+C.
func cleanUp(c *client, repos []repository, keep bool) error {
	if len(repos) == 0 {
		return nil
	}
	if keep {
		fmt.Printf("\nKept %d repositories; their names start with %s\n", len(repos), strings.Join(strings.Split(repos[0].Name, "-")[:2], "-"))
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var errs []error
	for _, r := range repos {
		if _, _, err := c.do(ctx, request{method: http.MethodDelete, path: "/api/v1/repositories/" + r.ID}); err != nil {
			errs = append(errs, fmt.Errorf("repository %s was not deleted: %w", r.Name, err))
		}
	}
	fmt.Printf("\nDeleted %d of %d repositories\n", len(repos)-len(errs), len(repos))
	return errors.Join(errs...)
}
