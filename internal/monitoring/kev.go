// Package monitoring keeps released artifacts under watch after they are
// published, as the EU Cyber Resilience Act expects for the whole support
// period:
//
//   - it syncs the CISA Known Exploited Vulnerabilities (KEV) catalog,
//   - matches it against the findings of every artifact's latest scan and
//     records each match as an exposure, raising an alert the first time, so
//     the 24-hour Art. 14 early-warning clock is not missed,
//   - and re-scans artifacts whose last scan is older than a threshold, so
//     findings follow the scanners' current vulnerability data.
//
// Work runs on one replica at a time (a Postgres advisory lock), so several
// API servers can share a database.
package monitoring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// DefaultKEVFeedURL is CISA's published catalog.
const DefaultKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// maxFeedBytes bounds the catalog download (it is a few MB today).
const maxFeedBytes = 64 << 20

var cvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// KEVEntry is one known exploited vulnerability.
type KEVEntry struct {
	CVEID             string
	VendorProject     string
	Product           string
	VulnerabilityName string
	ShortDescription  string
	RequiredAction    string
	DateAdded         *time.Time
	DueDate           *time.Time
	KnownRansomware   bool
}

type kevFeed struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		KnownRansomware   string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

// ErrEmptyFeed means the feed parsed but listed nothing; a sync would then
// look like "nothing is exploited", so it is refused.
var ErrEmptyFeed = errors.New("KEV feed lists no vulnerabilities")

// ParseKEV reads a catalog in CISA's JSON format. Entries without a valid
// CVE ID are skipped; duplicates are merged.
func ParseKEV(r io.Reader) ([]KEVEntry, string, error) {
	var feed kevFeed
	dec := json.NewDecoder(io.LimitReader(r, maxFeedBytes))
	if err := dec.Decode(&feed); err != nil {
		return nil, "", fmt.Errorf("decode KEV feed: %w", err)
	}
	seen := map[string]bool{}
	out := make([]KEVEntry, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if !cvePattern.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, KEVEntry{
			CVEID:             id,
			VendorProject:     clip(v.VendorProject, 255),
			Product:           clip(v.Product, 255),
			VulnerabilityName: clip(v.VulnerabilityName, 500),
			ShortDescription:  clip(v.ShortDescription, 4000),
			RequiredAction:    clip(v.RequiredAction, 4000),
			DateAdded:         parseDate(v.DateAdded),
			DueDate:           parseDate(v.DueDate),
			// CISA writes "Known" or "Unknown".
			KnownRansomware: strings.EqualFold(strings.TrimSpace(v.KnownRansomware), "known"),
		})
	}
	if len(out) == 0 {
		return nil, feed.CatalogVersion, ErrEmptyFeed
	}
	return out, feed.CatalogVersion, nil
}

func parseDate(s string) *time.Time {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	return &t
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// FetchKEV reads the catalog from an https:// URL, or from a file:// URL or
// plain path for air-gapped installations that mirror the feed.
func FetchKEV(ctx context.Context, client *http.Client, feedURL string) ([]KEVEntry, string, error) {
	u, err := url.Parse(feedURL)
	if err != nil {
		return nil, "", fmt.Errorf("invalid KEV feed URL: %w", err)
	}
	switch u.Scheme {
	case "https", "http":
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "SecureStor-Monitoring/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return nil, "", fmt.Errorf("fetch KEV feed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("fetch KEV feed: unexpected status %s", resp.Status)
		}
		return ParseKEV(resp.Body)
	case "file", "":
		path := u.Path
		if u.Scheme == "" {
			path = feedURL
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, "", fmt.Errorf("open KEV feed: %w", err)
		}
		defer f.Close()
		return ParseKEV(f)
	default:
		return nil, "", fmt.Errorf("unsupported KEV feed URL scheme %q", u.Scheme)
	}
}
