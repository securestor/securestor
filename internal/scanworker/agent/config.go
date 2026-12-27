//go:build unix

// Package agent is the scan worker: it takes jobs from the server and runs
// each in a sandboxed process of its own.
//
// The supervisor (Run) holds the worker token and talks to the server. It
// never opens an artifact's contents: it starts one "run-job" process per job,
// which has no token, can write only its scratch folder and is ended with
// everything it started, by a guard process (GuardJob) that outlives it. The
// scanner programs it runs are limited once more: they cannot change the
// artifact and, but for the few that look up packages online, cannot open a
// network connection.
package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/securestor/securestor/internal/sandbox"
	"github.com/securestor/securestor/internal/scanworker"
)

// Config is the worker's configuration.
type Config struct {
	Server    *url.URL
	Token     string
	CAFile    string
	ID        string
	Slots     int
	WorkDir   string // scratch folders of jobs
	DataDir   string // vulnerability databases
	Update    bool   // download databases
	DepScanDB string // app, full or off
	ReadPaths []string
	Isolation string
}

// ConfigFromEnv reads and checks the configuration.
func ConfigFromEnv() (*Config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := &Config{
		CAFile:    get("SCAN_WORKER_CA", ""),
		WorkDir:   get("SCAN_WORKER_DIR", "/work"),
		DataDir:   get("SCAN_WORKER_DATA", "/data"),
		DepScanDB: get("SCAN_WORKER_DEPSCAN_DB", "app"),
		Isolation: scanworker.IsolationSandbox,
	}
	var err error
	if c.Server, err = url.Parse(get("SCAN_WORKER_SERVER", "")); err != nil || c.Server.Host == "" ||
		(c.Server.Scheme != "http" && c.Server.Scheme != "https") {
		return nil, errors.New("set SCAN_WORKER_SERVER to the server's address for workers, for example http://api:8092")
	}
	tokens, err := scanworker.TokensFromEnv()
	if err != nil {
		return nil, err
	}
	c.Token = tokens[0]

	c.Slots = max(2, runtime.NumCPU()/2)
	if v := get("SCAN_WORKER_SLOTS", ""); v != "" {
		if c.Slots, err = strconv.Atoi(v); err != nil || c.Slots < 1 || c.Slots > 256 {
			return nil, fmt.Errorf("SCAN_WORKER_SLOTS is %q; use a number from 1 to 256", v)
		}
	}
	if c.Update, err = strconv.ParseBool(get("SCAN_WORKER_UPDATE", "true")); err != nil {
		return nil, errors.New("SCAN_WORKER_UPDATE must be true or false")
	}
	if c.DepScanDB != "app" && c.DepScanDB != "full" && c.DepScanDB != "off" {
		return nil, fmt.Errorf("SCAN_WORKER_DEPSCAN_DB is %q; use app, full or off", c.DepScanDB)
	}
	for _, dir := range []*string{&c.WorkDir, &c.DataDir} {
		if *dir, err = filepath.Abs(*dir); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return nil, fmt.Errorf("the worker needs a folder it can write: %w", err)
		}
	}
	c.ReadPaths = filepath.SplitList(get("SCAN_WORKER_READ_PATHS", ""))

	if err := sandbox.Supported(); err != nil {
		switch mode := get("SCAN_WORKER_SANDBOX", "required"); mode {
		case "optional":
			c.Isolation = scanworker.IsolationDegraded
		default:
			return nil, fmt.Errorf("%w. Scanners would be able to read the worker's files. "+
				"Use a host with Landlock, or accept this with SCAN_WORKER_SANDBOX=optional", err)
		}
	}

	host, _ := os.Hostname()
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	clean := strings.Map(func(r rune) rune {
		if r == '-' || r == '.' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return r
		}
		return '-'
	}, host)
	c.ID = clean[:min(len(clean), 100)] + "-" + hex.EncodeToString(suffix)
	return c, nil
}
