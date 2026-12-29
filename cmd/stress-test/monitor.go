package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sync"
	"text/tabwriter"
	"time"
)

// probe is something a user waits for, measured while the uploads run.
type probe struct {
	name string
	path string // of the API; "" for the web interface's own files
}

// probes are the web interface's files and the requests its main screens make.
var probes = []probe{
	{"UI: page, scripts and styles", ""},
	{"API: dashboard, repositories", "/api/v1/repositories/stats"},
	{"API: artifact list", "/api/v1/artifacts?limit=50&offset=0&sort_by=uploaded_at&sort_order=desc"},
	{"API: security findings", "/api/v1/security/findings"},
	{"API: health check", "/api/v1/health/ready"},
}

// restRounds are the rounds of probes before the load and after it.
const restRounds = 10

// phase holds what the probes measured in one part of the run.
type phase struct {
	name  string
	times [][]time.Duration // by probe
}

type monitor struct {
	c        *client
	interval time.Duration
	skip     []bool // by probe: did not work before there was any load
	phases   []*phase
	mu       sync.Mutex
	failures map[string]int
}

func newMonitor(c *client, interval time.Duration) *monitor {
	return &monitor{c: c, interval: interval, skip: make([]bool, len(probes)), failures: map[string]int{}}
}

func (m *monitor) begin(name string) *phase {
	p := &phase{name: name, times: make([][]time.Duration, len(probes))}
	m.phases = append(m.phases, p)
	return p
}

// check leaves out the probes that do not work without load, for example
// because the key's owner may not see the findings.
func (m *monitor) check(ctx context.Context) {
	for i, p := range probes {
		if _, err := m.measure(ctx, p); err != nil && ctx.Err() == nil {
			m.skip[i] = true
			fmt.Printf("Not measured: %s (%s)\n", p.name, summary(err))
		}
	}
}

// rest measures without load.
func (m *monitor) rest(ctx context.Context, name string) {
	p := m.begin(name)
	for range restRounds {
		m.round(ctx, p)
		select {
		case <-ctx.Done():
			return
		case <-time.After(m.interval / 2):
		}
	}
}

// during measures until the returned function is called. A round that takes
// longer than the interval delays the next one.
func (m *monitor) during(ctx context.Context, name string) (stop func()) {
	p := m.begin(name)
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(m.interval)
		defer tick.Stop()
		for {
			m.round(ctx, p)
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return func() { close(done); <-finished }
}

// round runs every probe once, at the same time as a browser would.
func (m *monitor) round(ctx context.Context, p *phase) {
	var wg sync.WaitGroup
	for i := range probes {
		if m.skip[i] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			took, err := m.measure(ctx, probes[i])
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			if err != nil {
				m.failures[p.name+", "+probes[i].name+": "+summary(err)]++
				return
			}
			p.times[i] = append(p.times[i], took)
		}()
	}
	wg.Wait()
}

func (m *monitor) measure(ctx context.Context, p probe) (time.Duration, error) {
	if p.path == "" {
		return m.loadPage(ctx)
	}
	_, took, err := m.c.do(ctx, request{method: http.MethodGet, path: p.path})
	return took, err
}

var assetRe = regexp.MustCompile(`(?:src|href)="(/[^"/][^"]*\.(?:js|css))"`)

// loadPage gets the web interface as a browser does on a first visit: the
// page, then its scripts and styles together. The time a browser needs to
// run them is not in it.
func (m *monitor) loadPage(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	page, err := m.file(ctx, "/")
	if err != nil {
		return 0, err
	}
	assets := assetRe.FindAllSubmatch(page, -1)
	if len(assets) == 0 {
		return 0, errors.New("the page names no scripts or styles")
	}
	errs := make([]error, len(assets))
	var wg sync.WaitGroup
	for i, a := range assets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = m.file(ctx, string(a[1]))
		}()
	}
	wg.Wait()
	return time.Since(start), errors.Join(errs...)
}

// file gets a public file, without the key.
func (m *monitor) file(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.c.base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = &statusError{"GET " + path, resp.StatusCode, ""}
	}
	return body, err
}

// report prints a table and returns an error if a probe failed under load.
func (m *monitor) report() error {
	if len(m.phases) == 0 {
		return nil
	}
	fmt.Println("\nResponse times of the web interface and the API (p50 / p95):")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprint(w, "\t")
	for _, p := range m.phases {
		fmt.Fprint(w, p.name, "\t")
	}
	fmt.Fprintln(w)
	for i, pr := range probes {
		if m.skip[i] {
			continue
		}
		fmt.Fprint(w, pr.name, "\t")
		for _, p := range m.phases {
			if len(p.times[i]) == 0 {
				fmt.Fprint(w, "-\t")
				continue
			}
			fmt.Fprintf(w, "%s / %s\t", ms(percentile(p.times[i], .5)), ms(percentile(p.times[i], .95)))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprint(w, "measurements\t")
	for _, p := range m.phases {
		most := 0
		for _, t := range p.times {
			most = max(most, len(t))
		}
		fmt.Fprintf(w, "%d\t", most)
	}
	fmt.Fprintln(w)
	w.Flush()

	failed := 0
	for text, n := range m.failures {
		if failed == 0 {
			fmt.Println("\nRequests of the web interface that failed:")
		}
		failed += n
		fmt.Printf("  %dx %s\n", n, text)
	}
	if failed > 0 {
		return fmt.Errorf("%d requests of the web interface failed under load", failed)
	}
	return nil
}
