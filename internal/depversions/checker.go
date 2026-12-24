package depversions

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Package identifies a package in its registry, as a purl names it.
type Package struct {
	Ecosystem string // purl type: npm, pypi, maven, golang, cargo, nuget, gem
	Namespace string // npm scope (@types), Maven groupId, Go module path prefix
	Name      string
}

// ParsePURL reads the package from a package URL:
// pkg:type/namespace/name@version?qualifiers#subpath.
func ParsePURL(purl string) (Package, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return Package{}, false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i > 0 && !strings.HasSuffix(rest[:i], "/") {
		rest = rest[:i]
	}
	rest = strings.Trim(rest, "/")
	typ, path, ok := strings.Cut(rest, "/")
	if !ok || path == "" {
		return Package{}, false
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		d, err := url.PathUnescape(s)
		if err != nil {
			return Package{}, false
		}
		segs[i] = d
	}
	p := Package{Ecosystem: strings.ToLower(typ), Name: segs[len(segs)-1]}
	if len(segs) > 1 {
		p.Namespace = strings.Join(segs[:len(segs)-1], "/")
	}
	if p.Name == "" {
		return Package{}, false
	}
	switch p.Ecosystem { // purl spec: these names are case-insensitive
	case "pypi":
		p.Name = strings.ToLower(strings.ReplaceAll(p.Name, "_", "-"))
	case "npm", "nuget":
		p.Name = strings.ToLower(p.Name)
	}
	return p, true
}

// Result is the latest version found for one package. Latest is empty when it
// is unknown: NotFound (the registry does not have the package) or Err.
type Result struct {
	Latest   string
	NotFound bool
	Err      error
}

// Config controls the lookups.
type Config struct {
	Enabled     bool
	Registries  Registries
	MaxLookups  int           // registry lookups per scan; the rest are reported unchecked
	Budget      time.Duration // time per scan for all lookups
	Concurrency int
	CacheTTL    time.Duration
}

// ConfigFromEnv reads DEPENDENCY_OUTDATED_CHECK (on|off, default on),
// DEPENDENCY_OUTDATED_MAX_LOOKUPS (default 1000),
// DEPENDENCY_OUTDATED_TIMEOUT_SECONDS (default 60) and, to use a mirror,
// DEPENDENCY_REGISTRY_{NPM,PYPI,MAVEN,GO,CARGO,NUGET,RUBYGEMS}_URL.
func ConfigFromEnv() Config {
	cfg := Config{
		Enabled:     true,
		Registries:  DefaultRegistries(),
		MaxLookups:  envInt("DEPENDENCY_OUTDATED_MAX_LOOKUPS", 1000, 0, 100000),
		Budget:      time.Duration(envInt("DEPENDENCY_OUTDATED_TIMEOUT_SECONDS", 60, 1, 3600)) * time.Second,
		Concurrency: 8,
		CacheTTL:    12 * time.Hour,
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DEPENDENCY_OUTDATED_CHECK"))) {
	case "off", "false", "0", "no", "disabled":
		cfg.Enabled = false
	}
	for env, dst := range map[string]*string{
		"NPM": &cfg.Registries.NPM, "PYPI": &cfg.Registries.PyPI, "MAVEN": &cfg.Registries.Maven,
		"GO": &cfg.Registries.Go, "CARGO": &cfg.Registries.Cargo, "NUGET": &cfg.Registries.NuGet,
		"RUBYGEMS": &cfg.Registries.RubyGems,
	} {
		if v := strings.TrimRight(strings.TrimSpace(os.Getenv("DEPENDENCY_REGISTRY_"+env+"_URL")), "/"); v != "" {
			*dst = v
		}
	}
	return cfg
}

func envInt(name string, def, lo, hi int) int {
	n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name)))
	if err != nil || n < lo || n > hi {
		return def
	}
	return n
}

// Checker looks up latest versions, caching results in memory across scans.
// It is safe for concurrent use.
type Checker struct {
	cfg    Config
	reg    Registries
	client *http.Client

	mu    sync.Mutex
	cache map[Package]cached
}

type cached struct {
	res     Result
	expires time.Time
}

const (
	maxCacheEntries  = 100000
	errorCacheTTL    = 10 * time.Minute
	notFoundCacheTTL = 24 * time.Hour
	// breakerFailures consecutive failures from one registry skip it for the
	// rest of a scan (an air-gapped server, a registry outage).
	breakerFailures = 5
)

// NewChecker returns a checker; a nil *Checker never looks anything up.
func NewChecker(cfg Config) *Checker {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	if cfg.Budget <= 0 {
		cfg.Budget = time.Minute
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 12 * time.Hour
	}
	return &Checker{
		cfg: cfg, reg: cfg.Registries,
		client: &http.Client{Timeout: 15 * time.Second},
		cache:  map[Package]cached{},
	}
}

// Enabled reports whether lookups run at all.
func (c *Checker) Enabled() bool { return c != nil && c.cfg.Enabled }

// MaxLookups is the per-scan lookup limit (0: unlimited).
func (c *Checker) MaxLookups() int { return c.cfg.MaxLookups }

// LatestMany looks up each package once, in parallel, within the configured
// time budget. Packages of unsupported ecosystems, and any left when the
// budget runs out, are absent from the result.
func (c *Checker) LatestMany(ctx context.Context, pkgs []Package) map[Package]Result {
	out := make(map[Package]Result, len(pkgs))
	if !c.Enabled() || len(pkgs) == 0 {
		return out
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Budget)
	defer cancel()

	var (
		mu       sync.Mutex
		failures = map[string]int{} // consecutive failures per ecosystem
		work     = make(chan Package)
		wg       sync.WaitGroup
	)
	tripped := func(eco string) bool {
		mu.Lock()
		defer mu.Unlock()
		return failures[eco] >= breakerFailures
	}
	for i := 0; i < c.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range work {
				if tripped(p.Ecosystem) {
					continue
				}
				res := c.Latest(ctx, p)
				if ctx.Err() != nil && res.Err != nil {
					continue // out of time: unchecked, not failed
				}
				mu.Lock()
				out[p] = res
				if res.Err != nil {
					failures[p.Ecosystem]++
				} else {
					failures[p.Ecosystem] = 0
				}
				mu.Unlock()
			}
		}()
	}
	seen := map[Package]bool{}
feed:
	for _, p := range pkgs {
		if seen[p] || !Supported(p.Ecosystem) {
			continue
		}
		seen[p] = true
		select {
		case work <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	return out
}

// Latest looks up one package, from the cache when it is fresh.
func (c *Checker) Latest(ctx context.Context, p Package) Result {
	lookup, ok := ecosystems[p.Ecosystem]
	if !ok {
		return Result{NotFound: true}
	}
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.cache[p]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		return e.res
	}
	c.mu.Unlock()

	latest, err := lookup(c, ctx, p)
	res := Result{Latest: strings.TrimSpace(latest)}
	ttl := c.cfg.CacheTTL
	switch {
	case errors.Is(err, ErrNotFound) || (err == nil && res.Latest == ""):
		res, ttl = Result{NotFound: true}, notFoundCacheTTL
	case err != nil:
		res, ttl = Result{Err: err}, errorCacheTTL
		if ctx.Err() != nil {
			return res // our own deadline, not the registry's fault: don't cache
		}
	}
	c.store(p, res, now.Add(ttl))
	return res
}

func (c *Checker) store(p Package, res Result, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= maxCacheEntries {
		now := time.Now()
		for k, e := range c.cache {
			if now.After(e.expires) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= maxCacheEntries {
			return
		}
	}
	c.cache[p] = cached{res: res, expires: expires}
}
