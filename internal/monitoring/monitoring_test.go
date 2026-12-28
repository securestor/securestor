package monitoring

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleFeed = `{
  "catalogVersion": "2026.12.16",
  "vulnerabilities": [
    {"cveID": "CVE-2024-3094", "vendorProject": "Tukaani", "product": "xz", "vulnerabilityName": "XZ Utils backdoor",
     "dateAdded": "2024-04-01", "shortDescription": "Embedded malicious code.", "requiredAction": "Downgrade.",
     "dueDate": "2024-04-22", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": " cve-2021-44228 ", "vendorProject": "Apache", "product": "Log4j2", "dateAdded": "2021-12-10",
     "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2021-44228", "product": "duplicate"},
    {"cveID": "not-a-cve"}
  ]
}`

const sampleEUFeed = `[
  {"cveId": "CVE-2025-59719", "euvdId": "EUVD-2025-202191", "vendorProject": "Fortinet", "product": "Fortiweb", "dateAdded": "2026-01-27", "sources": ["eukev_kev"]},
  {"cveId": "CVE-2024-3094", "euvdId": "EUVD-2024-1", "dateAdded": "2024-04-05", "sources": ["cisa_kev", "eukev_kev"]},
  {"cveId": "cve-2021-44228", "euvdId": "EUVD-2021-2", "dateAdded": "2021-12-10", "sources": ["cisa_kev"]},
  {"cveId": "CVE-2021-44228", "sources": ["eukev_kev"]},
  {"cveId": "", "euvdId": "EUVD-2026-3", "sources": ["eukev_kev"]}
]`

func TestParseEU(t *testing.T) {
	entries, _, err := ParseEU(strings.NewReader(sampleEUFeed))
	if err != nil || len(entries) != 3 {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
	for i, want := range []string{"eu", "cisa eu", "cisa"} {
		if got := strings.Join(entries[i].Sources, " "); got != want {
			t.Errorf("%s: sources %q, want %q", entries[i].CVEID, got, want)
		}
	}
	if e := entries[0]; e.EUVDID != "EUVD-2025-202191" || e.Product != "Fortiweb" || e.DateAdded == nil {
		t.Errorf("%+v", e)
	}
	if _, _, err := ParseEU(strings.NewReader(`[]`)); !errors.Is(err, ErrEmptyFeed) {
		t.Errorf("empty list must be refused, got %v", err)
	}
	if _, _, err := ParseEU(strings.NewReader(sampleFeed)); err == nil {
		t.Error("the other format must fail")
	}
	for value, want := range map[string]string{"": DefaultEUFeedURL, "OFF": "", "/mirror/eu.json": "/mirror/eu.json"} {
		c := ConfigFromEnv(func(k, fb string) string {
			if k == "KEV_EU_FEED_URL" {
				return value
			}
			return fb
		})
		if c.EUFeedURL != want {
			t.Errorf("KEV_EU_FEED_URL=%q: %q", value, c.EUFeedURL)
		}
	}
}

func TestParseKEV(t *testing.T) {
	entries, version, err := ParseKEV(strings.NewReader(sampleFeed))
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.12.16" || len(entries) != 2 {
		t.Fatalf("version %q, %d entries: %+v", version, len(entries), entries)
	}
	xz, log4j := entries[0], entries[1]
	if xz.CVEID != "CVE-2024-3094" || xz.DateAdded == nil || xz.DateAdded.Format("2006-01-02") != "2024-04-01" || xz.KnownRansomware {
		t.Errorf("xz: %+v", xz)
	}
	if log4j.CVEID != "CVE-2021-44228" || !log4j.KnownRansomware || log4j.Product != "Log4j2" {
		t.Errorf("log4j: %+v (duplicates keep the first entry)", log4j)
	}

	if _, _, err := ParseKEV(strings.NewReader(`{"vulnerabilities": []}`)); !errors.Is(err, ErrEmptyFeed) {
		t.Errorf("empty feed must be refused, got %v", err)
	}
	if _, _, err := ParseKEV(strings.NewReader(`<html>`)); err == nil {
		t.Error("garbage must fail")
	}
}

func TestFetchKEV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(sampleFeed))
	}))
	defer srv.Close()
	ctx := context.Background()

	if entries, _, err := FetchKEV(ctx, srv.Client(), srv.URL+"/feed.json"); err != nil || len(entries) != 2 {
		t.Errorf("https feed: %d, %v", len(entries), err)
	}
	if _, _, err := FetchKEV(ctx, srv.Client(), srv.URL+"/missing"); err == nil {
		t.Error("404 must fail")
	}

	// Air-gapped mirror: a file path or file:// URL
	path := filepath.Join(t.TempDir(), "kev.json")
	if err := os.WriteFile(path, []byte(sampleFeed), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{path, "file://" + path} {
		if entries, _, err := FetchKEV(ctx, nil, u); err != nil || len(entries) != 2 {
			t.Errorf("%s: %d, %v", u, len(entries), err)
		}
	}
	if _, _, err := FetchKEV(ctx, nil, "ftp://example.com/kev.json"); err == nil {
		t.Error("unsupported scheme must fail")
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{}
	lookup := func(k, fallback string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return fallback
	}
	if c := ConfigFromEnv(lookup); c != DefaultConfig() {
		t.Errorf("defaults: %+v", c)
	}

	env = map[string]string{
		"MONITORING_ENABLED": "false", "KEV_FEED_URL": "/mirror/kev.json",
		"KEV_SYNC_INTERVAL": "6h", "MONITOR_MATCH_INTERVAL": "10s",
		"SCAN_REFRESH_AFTER": "0", "SCAN_REFRESH_BATCH": "-3", "SCAN_REFRESH_INTERVAL": "nonsense",
	}
	c := ConfigFromEnv(lookup)
	if c.Enabled || c.KEVFeedURL != "/mirror/kev.json" || c.KEVSyncInterval != 6*time.Hour {
		t.Errorf("overrides: %+v", c)
	}
	if c.MatchInterval != time.Minute {
		t.Errorf("match interval must be at least a minute, got %s", c.MatchInterval)
	}
	if c.RefreshAfter != 0 || c.RefreshBatch != 20 || c.RefreshInterval != time.Hour {
		t.Errorf("refresh: 0 disables, invalid values keep defaults: %+v", c)
	}
}
