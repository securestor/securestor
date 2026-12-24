package migrate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Formats the migrator understands.
const (
	FormatNPM     = "npm"
	FormatPyPI    = "pypi"
	FormatMaven   = "maven"
	FormatGeneric = "generic"
	FormatDocker  = "docker"
)

// Options configure one migration run.
type Options struct {
	Format      string
	Source      Source // file formats
	Dest        *Dest
	SourceRef   string // recorded on generic uploads, e.g. "artifactory:libs-release"
	PathPrefix  string // only migrate paths under this prefix
	DryRun      bool
	Concurrency int
	State       *State
	Logf        func(format string, args ...interface{})

	// Docker
	SrcRegistry, DstRegistry *Registry
	Images                   []string // default: the source catalog
}

// Stats summarizes a run.
type Stats struct {
	Copied, Skipped, Existing, Failed int64
}

func (s Stats) String() string {
	return fmt.Sprintf("%d copied, %d already in SecureStor, %d skipped, %d failed", s.Copied, s.Existing, s.Skipped, s.Failed)
}

// Run migrates everything Options select. It keeps going past individual
// failures and returns an error if any item failed.
func Run(ctx context.Context, o Options) (Stats, error) {
	if o.Logf == nil {
		o.Logf = func(string, ...interface{}) {}
	}
	if o.Concurrency < 1 {
		o.Concurrency = 1
	}
	var st Stats
	var err error
	if o.Format == FormatDocker {
		err = runDocker(ctx, o, &st)
	} else {
		err = runFiles(ctx, o, &st)
	}
	if err == nil && st.Failed > 0 {
		err = fmt.Errorf("%d item(s) failed; rerun with the same state file to retry them", st.Failed)
	}
	return st, err
}

type job struct {
	item   Item
	latest string
}

func runFiles(ctx context.Context, o Options, st *Stats) error {
	var jobs []job
	err := o.Source.List(ctx, func(it Item) error {
		if o.PathPrefix != "" && !strings.HasPrefix(it.Path, strings.TrimPrefix(o.PathPrefix, "/")) {
			return nil
		}
		if !wanted(o.Format, it.Path) {
			atomic.AddInt64(&st.Skipped, 1)
			return nil
		}
		if o.State.Done(o.Format + ":" + it.Path) {
			atomic.AddInt64(&st.Existing, 1)
			return nil
		}
		jobs = append(jobs, job{item: it})
		return nil
	})
	if err != nil {
		return err
	}
	if o.Format == FormatNPM {
		assignNPMLatest(jobs)
	}
	o.Logf("%d file(s) to migrate", len(jobs))
	if o.DryRun {
		for _, j := range jobs {
			o.Logf("would copy %s", j.item.Path)
		}
		return nil
	}

	ch := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < o.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				err := copyFile(ctx, o, j)
				switch {
				case err == nil:
					atomic.AddInt64(&st.Copied, 1)
					o.Logf("copied %s", j.item.Path)
					o.State.Mark(o.Format + ":" + j.item.Path)
				case errors.Is(err, ErrExists):
					atomic.AddInt64(&st.Existing, 1)
					o.Logf("exists %s", j.item.Path)
					o.State.Mark(o.Format + ":" + j.item.Path)
				default:
					atomic.AddInt64(&st.Failed, 1)
					o.Logf("FAILED %s: %v", j.item.Path, err)
				}
			}
		}()
	}
	for _, j := range jobs {
		select {
		case ch <- j:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(ch)
	wg.Wait()
	return ctx.Err()
}

func wanted(format, p string) bool {
	base := path.Base(p)
	switch format {
	case FormatNPM:
		return strings.HasSuffix(base, ".tgz")
	case FormatPyPI:
		_, _, _, ok := PyPIFileInfo(base)
		return ok
	case FormatMaven:
		return !IsMavenMetadata(p)
	}
	return true
}

func copyFile(ctx context.Context, o Options, j job) error {
	data, err := o.Source.Fetch(ctx, j.item)
	if err != nil {
		return err
	}
	switch o.Format {
	case FormatNPM:
		pkg, err := ReadNPMTarball(data)
		if err != nil {
			return err
		}
		latest := j.latest
		if name, _, ok := npmPathInfo(j.item.Path); ok && name != pkg.Name {
			latest = "" // the path did not describe this package
		}
		return o.Dest.PublishNPM(ctx, pkg, data, latest)
	case FormatPyPI:
		return o.Dest.UploadPyPI(ctx, path.Base(j.item.Path), data)
	default:
		return o.Dest.UploadGeneric(ctx, j.item, data, o.SourceRef)
	}
}

// npmPathInfo reads "<name>/-/<file>.tgz" (the layout Artifactory and Nexus use).
func npmPathInfo(p string) (name, version string, ok bool) {
	i := strings.Index(p, "/-/")
	if i <= 0 {
		return "", "", false
	}
	name = p[:i]
	file := p[i+3:]
	prefix := path.Base(name) + "-"
	if !strings.HasPrefix(file, prefix) || !strings.HasSuffix(file, ".tgz") {
		return "", "", false
	}
	return name, strings.TrimSuffix(strings.TrimPrefix(file, prefix), ".tgz"), true
}

// assignNPMLatest gives each job the highest stable version of its package,
// so "latest" ends on that version whatever order the uploads finish in.
func assignNPMLatest(jobs []job) {
	best := map[string]string{}
	for _, j := range jobs {
		name, v, ok := npmPathInfo(j.item.Path)
		if !ok {
			continue
		}
		if sv, ok := parseSemver(v); ok && sv.pre == "" {
			if cur, ok := parseSemver(best[name]); !ok || cur.less(sv) {
				best[name] = v
			}
		}
	}
	for i := range jobs {
		if name, _, ok := npmPathInfo(jobs[i].item.Path); ok {
			jobs[i].latest = best[name]
		}
	}
}

type semver struct {
	n   [3]int
	pre string
}

func parseSemver(v string) (semver, bool) {
	var s semver
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		s.pre, v = v[i+1:], v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return s, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return s, false
		}
		s.n[i] = n
	}
	return s, true
}

func (a semver) less(b semver) bool {
	for i := range a.n {
		if a.n[i] != b.n[i] {
			return a.n[i] < b.n[i]
		}
	}
	return a.pre != "" && b.pre == ""
}

func runDocker(ctx context.Context, o Options, st *Stats) error {
	images := o.Images
	if len(images) == 0 {
		var err error
		if images, err = o.SrcRegistry.Catalog(ctx); err != nil {
			return fmt.Errorf("list source images: %w", err)
		}
	}
	sort.Strings(images)
	for _, image := range images {
		if o.PathPrefix != "" && !strings.HasPrefix(image, o.PathPrefix) {
			continue
		}
		tags, err := o.SrcRegistry.Tags(ctx, image)
		if err != nil {
			atomic.AddInt64(&st.Failed, 1)
			o.Logf("FAILED %s: list tags: %v", image, err)
			continue
		}
		sort.Strings(tags)
		for _, tag := range tags {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			key := "docker:" + image + ":" + tag
			if o.State.Done(key) {
				atomic.AddInt64(&st.Existing, 1)
				continue
			}
			if o.DryRun {
				o.Logf("would copy %s:%s", image, tag)
				continue
			}
			n, err := CopyImage(ctx, o.SrcRegistry, o.DstRegistry, image, tag)
			if err != nil {
				atomic.AddInt64(&st.Failed, 1)
				o.Logf("FAILED %s:%s: %v", image, tag, err)
				continue
			}
			atomic.AddInt64(&st.Copied, 1)
			o.Logf("copied %s:%s (%d new blob(s))", image, tag, n)
			o.State.Mark(key)
		}
	}
	return nil
}

// --- resumable state -----------------------------------------------------------

// State records finished items in a file (one JSON string per line), so an
// interrupted migration can be rerun without copying everything again.
type State struct {
	mu   sync.Mutex
	done map[string]bool
	f    *os.File
}

// OpenState loads (or creates) a state file. An empty path keeps state in memory.
func OpenState(p string) (*State, error) {
	s := &State{done: map[string]bool{}}
	if p == "" {
		return s, nil
	}
	if f, err := os.Open(p); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var k string
			if json.Unmarshal(sc.Bytes(), &k) == nil && k != "" {
				s.done[k] = true
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("read state file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	s.f = f
	return s, nil
}

// Done reports whether key finished in an earlier run.
func (s *State) Done(key string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.done[key]
}

// Mark records key as finished.
func (s *State) Mark(key string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done[key] {
		return
	}
	s.done[key] = true
	if s.f != nil {
		line, _ := json.Marshal(key)
		s.f.Write(append(line, '\n'))
	}
}

// Close closes the state file.
func (s *State) Close() error {
	if s == nil || s.f == nil {
		return nil
	}
	return s.f.Close()
}
