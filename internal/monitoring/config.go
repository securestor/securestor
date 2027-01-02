package monitoring

import (
	"strconv"
	"strings"
	"time"
)

// Config controls post-release monitoring. Read it with ConfigFromEnv:
//
//	MONITORING_ENABLED       run the background jobs (default: true)
//	KEV_FEED_URL             CISA KEV catalog; https://, file:// or a path for
//	                         air-gapped mirrors (default: CISA's feed)
//	KEV_EU_FEED_URL          the EU list, published by ENISA; as above, or "off"
//	KEV_SYNC_INTERVAL        how often to refresh both lists (default: 12h)
//	MONITOR_MATCH_INTERVAL   how often to match findings against them (default: 15m)
//	SCAN_REFRESH_AFTER       re-scan artifacts whose last scan is older; 0 disables (default: 168h)
//	SCAN_REFRESH_BATCH       artifacts re-scanned per run, those of supported product releases first (default: 20)
//	SCAN_REFRESH_INTERVAL    how often to look for stale scans (default: 1h)
//	SBOM_RECHECK_ENABLED     match stored SBOMs against new vulnerability data (default: true)
type Config struct {
	Enabled         bool
	KEVFeedURL      string
	EUFeedURL       string // empty: not used
	KEVSyncInterval time.Duration
	MatchInterval   time.Duration
	RefreshAfter    time.Duration
	RefreshBatch    int
	RefreshInterval time.Duration
	SBOMRecheck     bool
}

// DefaultConfig keeps the KEV match well inside the 24-hour CRA window.
func DefaultConfig() Config {
	return Config{
		Enabled:         true,
		KEVFeedURL:      DefaultKEVFeedURL,
		EUFeedURL:       DefaultEUFeedURL,
		KEVSyncInterval: 12 * time.Hour,
		MatchInterval:   15 * time.Minute,
		RefreshAfter:    7 * 24 * time.Hour,
		RefreshBatch:    20,
		RefreshInterval: time.Hour,
		SBOMRecheck:     true,
	}
}

// ConfigFromEnv reads the settings above; lookup has the signature of
// config.GetEnvWithFallback. Invalid values keep the default.
func ConfigFromEnv(lookup func(key, fallback string) string) Config {
	c := DefaultConfig()
	if v, err := strconv.ParseBool(lookup("MONITORING_ENABLED", "true")); err == nil {
		c.Enabled = v
	}
	if v, err := strconv.ParseBool(lookup("SBOM_RECHECK_ENABLED", "true")); err == nil {
		c.SBOMRecheck = v
	}
	if v := strings.TrimSpace(lookup("KEV_FEED_URL", "")); v != "" {
		c.KEVFeedURL = v
	}
	if v := strings.TrimSpace(lookup("KEV_EU_FEED_URL", "")); strings.EqualFold(v, "off") {
		c.EUFeedURL = ""
	} else if v != "" {
		c.EUFeedURL = v
	}
	duration := func(key string, target *time.Duration, allowZero bool) {
		v, err := time.ParseDuration(strings.TrimSpace(lookup(key, target.String())))
		if err == nil && (v > 0 || (allowZero && v == 0)) {
			*target = v
		}
	}
	duration("KEV_SYNC_INTERVAL", &c.KEVSyncInterval, false)
	duration("MONITOR_MATCH_INTERVAL", &c.MatchInterval, false)
	duration("SCAN_REFRESH_AFTER", &c.RefreshAfter, true)
	duration("SCAN_REFRESH_INTERVAL", &c.RefreshInterval, false)
	if v, err := strconv.Atoi(strings.TrimSpace(lookup("SCAN_REFRESH_BATCH", strconv.Itoa(c.RefreshBatch)))); err == nil && v > 0 {
		c.RefreshBatch = v
	}
	if c.MatchInterval < time.Minute {
		c.MatchInterval = time.Minute
	}
	return c
}
