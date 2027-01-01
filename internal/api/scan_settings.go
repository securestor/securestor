package api

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/securestor/securestor/internal/config"
	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/handlers"
	"github.com/securestor/securestor/internal/monitoring"
	"github.com/securestor/securestor/internal/sbom"
	"github.com/securestor/securestor/internal/scanner"
	"github.com/securestor/securestor/internal/scanworker"
	"github.com/securestor/securestor/internal/service"
	"github.com/securestor/securestor/internal/vulndb"
)

// scanSettings lists the scan settings in use, defaults and corrections of
// invalid values included, for the Scanners page. It shows no secrets: leave
// out URLs, which can carry credentials.
func scanSettings(policy downloadgate.Policy, vulnDB *vulndb.DB, scans *service.ScanService, proxy *handlers.RemoteProxyHandler, workers *scanworker.Server) func() []handlers.SettingGroup {
	monitor := monitoring.ConfigFromEnv(config.GetEnvWithFallback)
	sbomConfig := sbom.GeneratorConfigFromEnv("")
	malware := scanner.NewMalwareEngineFromEnv()

	return func() []handlers.SettingGroup {
		groups := []handlers.SettingGroup{executionSettings(workers)}

		if q, ok := scans.QueueConfig(); ok {
			groups = append(groups, handlers.SettingGroup{Title: "Scan queue", Items: []handlers.Setting{
				{Label: "Scans at once on each server", Value: strconv.Itoa(q.Workers), Key: "SCAN_WORKERS"},
				{Label: "Scans at once for one tenant", Value: strconv.Itoa(q.TenantMaxRunning), Key: "SCAN_TENANT_MAX_RUNNING"},
				{Label: "Scans one tenant can have waiting", Value: strconv.Itoa(q.MaxQueuedPerTenant), Key: "SCAN_QUEUE_MAX_PER_TENANT"},
			}})
		}

		gate := handlers.SettingGroup{Title: "Download gate", Items: []handlers.Setting{
			{Label: "When an artifact breaks the policy", Value: gateMode(policy.Mode), Key: "DOWNLOAD_GATE_MODE",
				Help: "A scan workflow can add a stricter gate for the artifacts it covers."},
			{Label: "Critical findings allowed", Value: limit(policy.MaxCritical), Key: "DOWNLOAD_GATE_MAX_CRITICAL"},
			{Label: "High findings allowed", Value: limit(policy.MaxHigh), Key: "DOWNLOAD_GATE_MAX_HIGH"},
			{Label: "Refuse artifacts not scanned yet", Value: yesNo(policy.BlockUnscanned), Key: "DOWNLOAD_GATE_BLOCK_UNSCANNED"},
			{Label: "Refuse artifacts whose scan failed", Value: yesNo(policy.BlockFailed), Key: "DOWNLOAD_GATE_BLOCK_FAILED",
				Help: "Also when only the malware scan failed."},
			{Label: "Refuse artifacts not checked for malware", Value: yesNo(policy.RequireMalwareScan), Key: "DOWNLOAD_GATE_REQUIRE_MALWARE_SCAN",
				Help: "Needs ClamAV. Also refuses images from remote Docker repositories, which are not checked."},
			maliciousSetting(policy, vulnDB),
		}}
		if proxy != nil {
			exceptions := "None"
			if len(policy.Exceptions) > 0 {
				exceptions = strings.Join(policy.Exceptions, ", ")
			}
			wait := "No wait"
			if policy.MinAge > 0 {
				wait = duration(policy.MinAge)
			}
			gate.Items = append(gate.Items,
				handlers.Setting{Label: "New versions from remote repositories wait", Value: wait, Key: "DOWNLOAD_GATE_MIN_AGE_DAYS",
					Help: "Hijacked releases are mostly found within days. A version that fixes a known vulnerability does not wait."},
				handlers.Setting{Label: "Packages that need not wait", Value: exceptions, Key: "DOWNLOAD_GATE_EXCEPTIONS"},
				handlers.Setting{Label: "Remote packages scanned at once", Value: strconv.Itoa(proxy.ScanConcurrency()), Key: "DOWNLOAD_GATE_SCAN_CONCURRENCY",
					Help: "Packages from remote repositories are scanned before their first download."},
				handlers.Setting{Label: "Time limit for a remote package's scan", Value: duration(policy.ScanTimeout), Key: "DOWNLOAD_GATE_SCAN_TIMEOUT"})
		}
		groups = append(groups, gate)

		engine := "Not installed"
		if malware.Available() {
			engine = scanner.MalwareEngineStatus(context.Background())
		}
		rescan, perRun := "Off", "Off"
		if monitor.Enabled && monitor.RefreshAfter > 0 {
			rescan = "After " + duration(monitor.RefreshAfter)
			perRun = strconv.Itoa(monitor.RefreshBatch) + " every " + strings.TrimPrefix(duration(monitor.RefreshInterval), "1 ")
		}
		sbomChecks := "Off"
		if monitor.Enabled && monitor.SBOMRecheck {
			sbomChecks = "When there is new data"
			if _, ok := scanner.SBOMDataBuilt(); !ok {
				sbomChecks = "Not possible: no vulnerability data, or Grype is missing"
			}
		}
		sbomValue := "Off"
		if sbomConfig.Enabled {
			sbomValue = "On, up to " + duration(sbomConfig.Timeout) + " each"
		}
		database := "Not ready"
		if built, ok := scanner.GrypeDBBuilt(); ok {
			database = "Built " + built.Format("2006-01-02 15:04") + " UTC"
		} else if ready, detail := scanner.GrypeDBStatus(); ready {
			database = "Ready"
		} else if detail != "" {
			database = "Not ready: " + detail
		}
		checks := handlers.SettingGroup{Title: "Checks and data", Items: []handlers.Setting{
			{Label: "Watch released artifacts for new vulnerabilities", Value: yesNo(monitor.Enabled), Key: "MONITORING_ENABLED"},
			{Label: "Check stored SBOMs for new vulnerabilities", Value: sbomChecks, Key: "SBOM_RECHECK_ENABLED",
				Help: "Finds vulnerabilities published after an artifact was scanned, without scanning its files again."},
			{Label: "Scan artifacts again", Value: rescan, Key: "SCAN_REFRESH_AFTER",
				Help: "Artifacts of released products that are still supported come first."},
			{Label: "Artifacts scanned again per run", Value: perRun, Key: "SCAN_REFRESH_BATCH",
				Help: "The server's log warns when this is too few to scan every artifact in time. SCAN_REFRESH_INTERVAL sets how often it runs."},
			{Label: "Generate an SBOM for each scan", Value: sbomValue, Key: "SBOM_GENERATION_ENABLED"},
			{Label: "Malware engine", Value: engine, Key: "CLAMAV_USE_CLAMD"},
			{Label: "Try found secrets at their provider", Value: yesNo(scanner.VerifiesSecrets()), Key: "SCAN_VERIFY_SECRETS",
				Help: "Shows whether a secret still works, but sends it to the service it belongs to."},
			{Label: "Grype vulnerability database", Value: database, Help: "Refreshed automatically."},
		}}
		if workers == nil {
			value, help := scanner.DepScanDBSetting()
			checks.Items = append(checks.Items, handlers.Setting{Label: "dep-scan vulnerability database", Value: value, Key: "DEPSCAN_DB", Help: help})
		}
		return append(groups, checks)
	}
}

// executionSettings says where scanners run, and which workers run them.
func executionSettings(workers *scanworker.Server) handlers.SettingGroup {
	group := handlers.SettingGroup{Title: "Where scanners run"}
	if workers == nil {
		group.Items = []handlers.Setting{{Label: "Scanners run in", Value: "The API server", Key: "SCAN_EXECUTION",
			Help: "Separate, sandboxed scan workers keep scanners away from the server's files and keys."}}
		return group
	}
	group.Items = []handlers.Setting{{Label: "Scanners run in", Value: "Separate scan workers", Key: "SCAN_EXECUTION"}}
	list := workers.Workers()
	for _, w := range list {
		state := "Not connected since " + w.Seen.UTC().Format("2006-01-02 15:04") + " UTC"
		switch {
		case w.Connected && w.Ready:
			state = fmt.Sprintf("Connected, %d of %d slots in use", w.Busy, w.Slots)
		case w.Connected:
			state = "Connected, downloading vulnerability data"
		}
		help := "Sandboxed: scanners reach only the artifact they scan."
		if w.Isolation != scanworker.IsolationSandbox {
			help = "Not fully isolated: this host's kernel does not offer Landlock."
		}
		if w.Trusted {
			help += " Inside the storage zones: it also gets files that may not leave them."
		}
		group.Items = append(group.Items, handlers.Setting{Label: w.ID, Value: state, Help: help})
	}
	if len(list) == 0 {
		group.Items = append(group.Items, handlers.Setting{Label: "Scan workers", Value: "None connected", Help: "Scans wait until one connects."})
	}
	if !slices.ContainsFunc(list, func(w scanworker.WorkerInfo) bool { return w.Trusted && w.Connected }) {
		group.Items = append(group.Items, handlers.Setting{Label: "Workers inside the storage zones", Value: "None connected", Key: "SCAN_WORKER_ZONE_TOKEN",
			Help: "Files that may not leave their storage zone cannot be scanned until a worker connects with this token."})
	}
	return group
}

// maliciousSetting also says when the check cannot work: its data is missing.
func maliciousSetting(policy downloadgate.Policy, db *vulndb.DB) handlers.Setting {
	s := handlers.Setting{Label: "Refuse known malicious packages", Value: yesNo(policy.BlockMalicious), Key: "DOWNLOAD_GATE_BLOCK_MALICIOUS",
		Help: "Also refuses artifacts that contain one, as found by their last scan."}
	if !policy.BlockMalicious {
		return s
	}
	if !db.Enabled() {
		s.Value, s.Help = "Not working", "It needs the vulnerability database (VULNDB_ENABLED)."
		return s
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sources, err := db.Sources(ctx)
	if err != nil {
		s.Value, s.Help = "Unknown", "The state of the vulnerability database could not be read."
		return s
	}
	var missing []string
	for _, src := range sources {
		if src.LastSuccess == nil {
			missing = append(missing, src.Ecosystem)
		}
	}
	if len(missing) > 0 {
		s.Value, s.Help = "Yes, once its data is downloaded", "Not downloaded yet: "+strings.Join(missing, ", ")+"."
	}
	return s
}

func gateMode(m downloadgate.Mode) string {
	switch m {
	case downloadgate.ModeOff:
		return "Do nothing (off)"
	case downloadgate.ModeWarn:
		return "Allow and log a warning (warn)"
	}
	return "Refuse the download (block)"
}

func limit(n int) string {
	if n < 0 {
		return "No limit"
	}
	return strconv.Itoa(n)
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

// duration writes whole days, hours, minutes or seconds.
func duration(d time.Duration) string {
	for _, unit := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}, {time.Second, "second"}} {
		if d >= unit.size && d%unit.size == 0 {
			n := int(d / unit.size)
			if n == 1 {
				return "1 " + unit.name
			}
			return strconv.Itoa(n) + " " + unit.name + "s"
		}
	}
	return d.String()
}
