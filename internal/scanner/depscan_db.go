package scanner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/securestor/securestor/internal/toolenv"
	"github.com/securestor/securestor/internal/vulndata"
)

// dep-scan needs a database of several GB. Left to itself, it downloads one
// inside each scan's time limit. Here the server downloads it once, in the
// background, and scans use it as it is.
//
// DEPSCAN_DB says which database: app (default), full or off. With VDB_HOME
// set, that folder holds a database someone else keeps: a scan worker, or the
// administrator of an offline server.

const (
	depScanProgram  = "depscan"
	depScanDBCheck  = 10 * time.Minute
	depScanDBFile   = "data.vdb6"
	depScanDBMarker = ".depscan-vdb-image" // names the image the database came from
)

type depScanDBState struct {
	mu       sync.Mutex
	managed  bool          // this process downloads the database
	updating chan struct{} // closed when the running update finishes; nil when none runs
	started  time.Time
	lastErr  error
}

var depScanDB = &depScanDBState{}

func depScanScope() string {
	switch v := strings.ToLower(strings.TrimSpace(os.Getenv("DEPSCAN_DB"))); v {
	case "off", "full":
		return v
	}
	return "app"
}

// depScanOff reports whether dep-scan is turned off.
func depScanOff() bool { return depScanScope() == "off" }

func depScanDBRoot() string {
	if dir := os.Getenv("DEPSCAN_DB_DIR"); dir != "" {
		return dir
	}
	if cache, err := os.UserCacheDir(); err == nil {
		return filepath.Join(cache, "securestor", "depscan")
	}
	return filepath.Join(os.TempDir(), "securestor-depscan")
}

// MaintainDepScanDB downloads dep-scan's database in the background and keeps
// it up to date until ctx ends. It does nothing where another process does
// that, or dep-scan is off or not installed.
func MaintainDepScanDB(ctx context.Context) {
	if remote != nil || depScanOff() || os.Getenv("VDB_HOME") != "" {
		return
	}
	if _, err := exec.LookPath(depScanProgram); err != nil {
		return
	}
	d := depScanDB
	d.begin()
	go func() {
		tick := time.NewTicker(depScanDBCheck)
		defer tick.Stop()
		for {
			d.finish(updateDepScanDB(ctx))
			select {
			case <-tick.C:
			case <-ctx.Done():
				return
			}
			d.begin()
		}
	}()
}

func updateDepScanDB(ctx context.Context) error {
	root, set := depScanDBRoot(), vulndata.DepScan(depScanScope())
	if dir, at := vulndata.Current(root); dir != "" && time.Since(at) < set.Every {
		return nil
	}
	// Replicas sharing the folder take turns; the next one finds it done.
	unlock, err := lockGrypeDBDir(ctx, root)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		slog.Warn("dep-scan database lock unavailable; updating without it", "component", "scanner", "error", err)
		unlock = func() {}
	}
	defer unlock()
	start := time.Now()
	fetched, err := vulndata.Update(ctx, root, set)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("dep-scan vulnerability database update failed", "component", "scanner", "error", err)
		}
		return err
	}
	if fetched {
		slog.Info("dep-scan vulnerability database ready", "component", "scanner", "took", time.Since(start).Round(time.Second).String())
	}
	return nil
}

func (d *depScanDBState) begin() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.managed, d.updating, d.started = true, make(chan struct{}), time.Now()
}

func (d *depScanDBState) finish(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastErr = err
	close(d.updating)
	d.updating = nil
}

// folder is the installed database, or why there is none.
func (d *depScanDBState) folder() (string, error) {
	if dir := os.Getenv("VDB_HOME"); dir != "" {
		if _, err := os.Stat(filepath.Join(dir, depScanDBFile)); err != nil {
			return "", errors.New("dep-scan's vulnerability database has not been downloaded")
		}
		return dir, nil
	}
	if dir, _ := vulndata.Current(depScanDBRoot()); dir != "" {
		return dir, nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.updating != nil:
		return "", fmt.Errorf("dep-scan's vulnerability database is downloading (started %s ago)", time.Since(d.started).Round(time.Second))
	case d.lastErr != nil:
		return "", fmt.Errorf("dep-scan's vulnerability database could not be downloaded: %w", d.lastErr)
	}
	return "", errors.New("dep-scan's vulnerability database has not been downloaded")
}

// ensure waits for a running first download, and returns the environment that
// makes dep-scan use the database as it is.
func (d *depScanDBState) ensure(ctx context.Context) ([]string, error) {
	d.mu.Lock()
	wait := d.updating
	d.mu.Unlock()
	dir, err := d.folder()
	if err != nil && wait != nil {
		select {
		case <-wait:
			dir, err = d.folder()
		case <-ctx.Done():
			return nil, fmt.Errorf("%w; this scan's time ran out first. Re-scan the artifact once the download finishes", err)
		}
	}
	if err != nil {
		return nil, err
	}
	env := []string{"VDB_HOME=" + dir, "VDB_SQLITE_IMMUTABLE=true", "VDB_AGE_HOURS=876000"}
	// dep-scan downloads again when asked for another image than it has
	if image, err := os.ReadFile(filepath.Join(dir, depScanDBMarker)); err == nil {
		env = append(env, "VDB_DATABASE_URL="+strings.TrimSpace(string(image)))
	}
	return toolenv.For(depScanProgram, env...), nil
}

// depScanDBProblem says why dep-scan cannot work now; empty when it can, or
// when another process keeps the database and reports on it.
func depScanDBProblem() string {
	d := depScanDB
	d.mu.Lock()
	known := d.managed || os.Getenv("VDB_HOME") != ""
	d.mu.Unlock()
	if !known || depScanOff() {
		return ""
	}
	if _, err := d.folder(); err != nil {
		return err.Error()
	}
	return ""
}

// DepScanDBSetting describes dep-scan's database for the settings page.
func DepScanDBSetting() (value, help string) {
	if depScanOff() {
		return "Off", "dep-scan is not used."
	}
	if _, err := exec.LookPath(depScanProgram); err != nil {
		return "Not installed", ""
	}
	if problem := depScanDBProblem(); problem != "" {
		return "Not ready: " + problem, "Set this to off on a server without internet access."
	}
	if depScanScope() == "full" {
		return "Ready, with operating system packages", "Refreshed weekly."
	}
	return "Ready, application packages", "Refreshed weekly."
}
