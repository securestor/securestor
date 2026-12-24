package scanner

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
)

// Grype needs its vulnerability database (several hundred MB) before it can
// match anything. Left to itself, every grype run checks for and downloads it,
// inside the scan's own timeout: the first scans after a start each try to
// download it at once and time out, and their scans report no vulnerabilities.
//
// grypeDB makes that a single download, started when the server starts and
// bound to its own deadline rather than any scan's. Scans wait for it; a scan
// whose deadline passes first fails with a message that says the database is
// still downloading. Once the database is in place, scans run grype with
// auto-update off, and the database is refreshed in the background.

const (
	grypeDBUpdateTimeout = 30 * time.Minute
	grypeDBRefreshEvery  = 12 * time.Hour
	grypeDBRetryAfter    = 2 * time.Minute
)

type grypeDBState struct {
	mu          sync.Mutex
	ready       bool          // a usable database is installed
	updating    chan struct{} // closed when the running update finishes; nil when none runs
	started     time.Time     // when the running update started
	lastCheck   time.Time     // when the last update finished
	lastErr     error         // the last update's error
	built       time.Time     // when the installed database was built, from "grype db status"
	run         func(ctx context.Context, bin string, args ...string) (string, error)
	updateLimit time.Duration
	// managedElsewhere: another process updates the database, this one only reads it.
	managedElsewhere bool
}

var grypeDB = &grypeDBState{run: runGrypeDBCommand, updateLimit: grypeDBUpdateTimeout}

// WarmGrypeDB starts downloading or checking the Grype database in the
// background, if grype is installed. Safe to call more than once.
func WarmGrypeDB() {
	bin, err := exec.LookPath("grype")
	if err != nil {
		return
	}
	grypeDB.startUpdate(bin)
}

// GrypeDBStatus reports whether the database is ready, and if not why.
func GrypeDBStatus() (ready bool, detail string) {
	if remote != nil {
		if status := remote.Status(); status != nil {
			return status.GrypeReady, status.GrypeDetail
		}
		return false, "no scan worker is connected"
	}
	g := grypeDB
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.ready:
		return true, ""
	case g.updating != nil:
		return false, fmt.Sprintf("the Grype vulnerability database is downloading (started %s ago)", time.Since(g.started).Round(time.Second))
	case g.lastErr != nil:
		return false, "the Grype vulnerability database could not be downloaded: " + g.lastErr.Error()
	}
	return false, "the Grype vulnerability database has not been downloaded yet"
}

// ensure waits until a usable database is installed or ctx ends. It returns
// the environment grype should run with.
func (g *grypeDBState) ensure(ctx context.Context, bin string) ([]string, error) {
	for {
		g.mu.Lock()
		if g.managedElsewhere {
			ready, err := g.ready, g.lastErr
			g.mu.Unlock()
			if !ready {
				return nil, fmt.Errorf("the Grype vulnerability database is not available: %w", err)
			}
			return grypeEnv(), nil
		}
		if g.ready {
			if time.Since(g.lastCheck) > grypeDBRefreshEvery && g.updating == nil {
				g.startUpdateLocked(bin) // refresh in the background; the current DB stays usable
			}
			g.mu.Unlock()
			return grypeEnv(), nil
		}
		if g.updating == nil {
			if g.lastErr != nil && time.Since(g.lastCheck) < grypeDBRetryAfter {
				err := g.lastErr
				g.mu.Unlock()
				return nil, fmt.Errorf("the Grype vulnerability database is not available: %w", err)
			}
			g.startUpdateLocked(bin)
		}
		wait, started := g.updating, g.started
		g.mu.Unlock()

		select {
		case <-wait:
			// loop: ready, or report the error
			g.mu.Lock()
			ready, err := g.ready, g.lastErr
			g.mu.Unlock()
			if !ready {
				return nil, fmt.Errorf("the Grype vulnerability database is not available: %w", err)
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("the Grype vulnerability database is still downloading (started %s ago); "+
				"this scan's time ran out first. Re-scan the artifact once the download finishes",
				time.Since(started).Round(time.Second))
		}
	}
}

func (g *grypeDBState) startUpdate(bin string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.updating == nil && !g.managedElsewhere {
		g.startUpdateLocked(bin)
	}
}

// startUpdateLocked runs "grype db check / update" detached from any scan.
func (g *grypeDBState) startUpdateLocked(bin string) {
	done := make(chan struct{})
	g.updating, g.started = done, time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), g.updateLimit)
		defer cancel()
		slog.Info("grype vulnerability database update started", "component", "scanner")
		start := time.Now()
		var status string
		// Replicas sharing the database directory take turns.
		unlock, err := lockGrypeDBDir(ctx, os.Getenv("GRYPE_DB_CACHE_DIR"))
		if err == nil {
			_, err = g.run(ctx, bin, "db", "update")
			unlock()
		} else if ctx.Err() == nil {
			// A volume without lock support: update anyway, as before.
			slog.Warn("grype database lock unavailable; updating without it", "component", "scanner", "error", err)
			_, err = g.run(ctx, bin, "db", "update")
		}
		if err == nil {
			status, err = g.run(ctx, bin, "db", "status")
		}

		g.mu.Lock()
		if err == nil {
			g.ready = true
			if built, ok := parseGrypeDBBuilt(status); ok {
				g.built = built
			}
			slog.Info("grype vulnerability database ready", "component", "scanner", "took", time.Since(start).Round(time.Second))
		} else {
			// A failed refresh leaves an existing database usable.
			if status, statusErr := g.run(ctx, bin, "db", "status"); statusErr == nil {
				g.ready = true
				if built, ok := parseGrypeDBBuilt(status); ok {
					g.built = built
				}
			}
			slog.Error("grype vulnerability database update failed", "component", "scanner", "error", err, "usable_existing_db", g.ready)
		}
		g.lastErr, g.lastCheck = err, time.Now()
		g.updating = nil
		g.mu.Unlock()
		close(done)
	}()
}

// WaitGrypeDB waits for the first update of the database to finish.
func WaitGrypeDB(ctx context.Context) error {
	bin, err := exec.LookPath("grype")
	if err != nil {
		return nil // no scanner here needs it
	}
	_, err = grypeDB.ensure(ctx, bin)
	return err
}

// GrypeDBBuilt returns when the installed vulnerability database was built.
// A later time means new vulnerability data.
func GrypeDBBuilt() (time.Time, bool) {
	if remote != nil {
		if status := remote.Status(); status != nil {
			return status.GrypeBuilt, status.GrypeReady && !status.GrypeBuilt.IsZero()
		}
		return time.Time{}, false
	}
	g := grypeDB
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.built, g.ready && !g.built.IsZero()
}

// MaintainGrypeDB starts a background refresh of the database when it is due,
// whether or not scans are running. Safe to call often.
func MaintainGrypeDB() {
	if remote != nil {
		return // the workers do
	}
	bin, err := exec.LookPath("grype")
	if err != nil {
		return
	}
	g := grypeDB
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.updating != nil || g.managedElsewhere {
		return
	}
	switch {
	case g.ready && time.Since(g.lastCheck) > grypeDBRefreshEvery,
		!g.ready && (g.lastErr == nil || time.Since(g.lastCheck) > grypeDBRetryAfter):
		g.startUpdateLocked(bin)
	}
}

// parseGrypeDBBuilt reads the "Built:" line of "grype db status".
func parseGrypeDBBuilt(status string) (time.Time, bool) {
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "built") {
			continue
		}
		value = strings.TrimSpace(value)
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05 -0700 MST", "2006-01-02 15:04:05 -0700 -0700", "2006-01-02"} {
			if t, err := time.Parse(layout, value); err == nil {
				return t.UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func runGrypeDBCommand(ctx context.Context, bin string, args ...string) (string, error) {
	cmd := toolenv.Command(ctx, bin, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	text := strings.TrimSpace(out.String())
	if err != nil {
		if ctx.Err() != nil {
			return text, fmt.Errorf("grype %s timed out after %s", strings.Join(args, " "), grypeDBUpdateTimeout)
		}
		if len(text) > 400 {
			text = text[len(text)-400:]
		}
		return text, fmt.Errorf("grype %s: %v: %s", strings.Join(args, " "), err, text)
	}
	return text, nil
}

// grypeEnv is the environment of a scan's grype run: the database is managed
// by grypeDB, so a scan never downloads or checks for updates itself.
func grypeEnv() []string {
	return toolenv.For("grype",
		"GRYPE_DB_AUTO_UPDATE=false",
		"GRYPE_CHECK_FOR_APP_UPDATE=false",
	)
}
