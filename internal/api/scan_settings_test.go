package api

import (
	"testing"
	"time"

	"github.com/securestor/securestor/internal/downloadgate"
	"github.com/securestor/securestor/internal/service"
)

func TestScanSettingsShowValuesInUse(t *testing.T) {
	t.Setenv("SCAN_WORKERS", "7")
	t.Setenv("SCAN_REFRESH_AFTER", "not a duration") // invalid: the default applies
	t.Setenv("KEV_FEED_URL", "https://user:hunter2@mirror.example/kev.json")
	scans := &service.ScanService{}
	scans.SetQueue(service.NewScanQueue(nil, service.ScanQueueConfigFromEnv(), nil))
	policy := downloadgate.DefaultPolicy()

	got := map[string]string{}
	for _, g := range scanSettings(policy, nil, scans, nil, nil)() {
		for _, s := range g.Items {
			got[s.Label] = s.Value
			if s.Key != "" {
				got[s.Key] = s.Value
			}
		}
	}
	for key, want := range map[string]string{
		"SCAN_WORKERS": "7", "SCAN_TENANT_MAX_RUNNING": "7", "DOWNLOAD_GATE_MODE": "Refuse the download (block)",
		"DOWNLOAD_GATE_MAX_CRITICAL": "0", "DOWNLOAD_GATE_MAX_HIGH": "No limit", "SCAN_REFRESH_AFTER": "After 7 days",
		"SCAN_REFRESH_BATCH": "20 every hour",
	} {
		if got[key] != want {
			t.Errorf("%s = %q, want %q", key, got[key], want)
		}
	}
	for label, value := range got {
		if value == "https://user:hunter2@mirror.example/kev.json" {
			t.Errorf("%s shows a URL with credentials", label)
		}
	}
	if d := duration(90 * time.Second); d != "90 seconds" {
		t.Errorf("duration: %s", d)
	}
}
