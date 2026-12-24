//go:build unix

package agent

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/vulndata"
)

// The supervisor keeps the vulnerability databases, so that scans need no
// network for them and cannot change them.
//
// Grype and ClamAV replace their files safely while scans read them, and get
// one folder each. Trivy and dep-scan overwrite theirs: see package vulndata.

const dataCheck = 10 * time.Minute

func (c *Config) dataSets() []vulndata.Set {
	sets := []vulndata.Set{{Name: "trivy", Program: "trivy", Every: 24 * time.Hour, Env: "TRIVY_CACHE_DIR", Fetch: [][]string{
		{"image", "--download-db-only", "--quiet", "--skip-version-check"},
		{"image", "--download-java-db-only", "--quiet", "--skip-version-check"},
	}}}
	if c.DepScanDB != "off" {
		sets = append(sets, vulndata.DepScan(c.DepScanDB))
	}
	return sets
}

func (c *Config) grypeDir() string { return filepath.Join(c.DataDir, "grype") }
func (c *Config) clamDir() string  { return filepath.Join(c.DataDir, "clamav") }

// current is the newest complete folder of a data set; empty when there is none.
func (c *Config) current(name string) string {
	dir, _ := vulndata.Current(filepath.Join(c.DataDir, name))
	return dir
}

// scanData are the settings that make scanners use the databases as they are.
func (c *Config) scanData(tmp string) map[string]string {
	env := map[string]string{
		"HOME": filepath.Join(tmp, "home"), "TMPDIR": tmp,
		"XDG_CACHE_HOME": filepath.Join(tmp, "home", "cache"), "XDG_CONFIG_HOME": filepath.Join(tmp, "home", "config"),
		"XDG_DATA_HOME": filepath.Join(tmp, "home", "data"), "XDG_RUNTIME_DIR": tmp,
		"GRYPE_DB_CACHE_DIR": c.grypeDir(), "GRYPE_DB_AUTO_UPDATE": "false", "GRYPE_DB_VALIDATE_AGE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false",
		"SYFT_CHECK_FOR_APP_UPDATE": "false",
		"CLAMAV_DATABASE_PATH":      c.clamDir(),
		"TRIVY_SKIP_DB_UPDATE":      "true", "TRIVY_SKIP_JAVA_DB_UPDATE": "true", "TRIVY_SKIP_CHECK_UPDATE": "true", "TRIVY_SKIP_VEX_REPO_UPDATE": "true",
		"TRIVY_OFFLINE_SCAN": "true", "TRIVY_SKIP_VERSION_CHECK": "true", "TRIVY_CACHE_BACKEND": "memory",
	}
	for _, set := range c.dataSets() {
		dir := c.current(set.Name)
		if dir == "" {
			dir = filepath.Join(tmp, "no-"+set.Name+"-database")
		}
		env[set.Env] = dir
	}
	return env
}

// prepareData points this process's own programs at the data folder.
func (c *Config) prepareData(tmp string) error {
	for _, dir := range []string{c.grypeDir(), c.clamDir(), filepath.Join(tmp, "home")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	for key, value := range map[string]string{
		"HOME": filepath.Join(tmp, "home"), "TMPDIR": tmp,
		"GRYPE_DB_CACHE_DIR": c.grypeDir(), "GRYPE_DB_CA_CERT": os.Getenv("GRYPE_DB_CA_CERT"),
		"CLAMAV_DATABASE_PATH": c.clamDir(),
		"DEPSCAN_DB":           c.DepScanDB, // also for the jobs, which inherit it
	} {
		if value == "" {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return err
		}
	}
	return nil
}

// updateNow brings the databases up to date and returns when the ones most
// scans use are there, or cannot be had.
func (c *Config) updateNow(ctx context.Context) {
	if err := scanner.WaitGrypeDB(ctx); err != nil {
		slog.Error("vulnerability data is missing; the scanners that use it will fail", "component", "scan-worker", "data", "grype", "error", err)
	}
	if !c.Update {
		return
	}
	c.updateClamAV(ctx)
	for _, set := range c.dataSets() {
		if set.Name != "depscan" || c.DepScanDB != "full" { // that one takes too long to wait for
			c.updateSet(ctx, set)
		}
	}
}

// maintainData keeps the databases up to date until ctx ends.
func (c *Config) maintainData(ctx context.Context) {
	tick := time.NewTicker(dataCheck)
	defer tick.Stop()
	lastClam := time.Now()
	for {
		if c.Update {
			for _, set := range c.dataSets() {
				c.updateSet(ctx, set)
			}
			if time.Since(lastClam) > 2*time.Hour {
				c.updateClamAV(ctx)
				lastClam = time.Now()
			}
			scanner.MaintainGrypeDB()
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

func (c *Config) updateSet(ctx context.Context, set vulndata.Set) {
	if _, err := exec.LookPath(set.Program); err != nil {
		return
	}
	start := time.Now()
	fetched, err := vulndata.Update(ctx, filepath.Join(c.DataDir, set.Name), set)
	if err != nil {
		slog.Error("vulnerability data update failed", "component", "scan-worker", "data", set.Name, "error", err, "usable_existing", c.current(set.Name) != "")
	} else if fetched {
		slog.Info("vulnerability data ready", "component", "scan-worker", "data", set.Name, "took", time.Since(start).Round(time.Second).String())
	}
}

func (c *Config) updateClamAV(ctx context.Context) {
	if _, err := exec.LookPath("freshclam"); err != nil {
		return
	}
	conf := filepath.Join(os.TempDir(), "freshclam.conf")
	text := "DatabaseDirectory " + c.clamDir() + "\nDatabaseMirror database.clamav.net\n"
	if owner := os.Getenv("USER"); owner != "" && os.Geteuid() == 0 {
		text += "DatabaseOwner " + owner + "\n"
	}
	err := os.WriteFile(conf, []byte(text), 0o600)
	if err == nil {
		err = vulndata.Run(ctx, nil, "freshclam", "--config-file="+conf, "--stdout")
	}
	if err != nil {
		slog.Error("vulnerability data update failed", "component", "scan-worker", "data", "clamav", "error", err)
	}
}
