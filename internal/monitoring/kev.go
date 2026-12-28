// Package monitoring keeps released artifacts under watch after they are
// published, as the EU Cyber Resilience Act expects for the whole support
// period:
//
//   - it syncs two lists of exploited vulnerabilities: CISA's Known Exploited
//     Vulnerabilities (KEV) catalog, and the EU list published by ENISA,
//   - matches them against the findings of every artifact's latest scan and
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

// DefaultEUFeedURL is ENISA's published list. It repeats CISA's entries and adds
// those reported by European teams.
const DefaultEUFeedURL = "https://euvdservices.enisa.europa.eu/api/kev/dump"

// Who reports a vulnerability as exploited.
const (
	SourceCISA = "cisa"
	SourceEU   = "eu"
)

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
	EUVDID            string   // its number in the EU vulnerability database
	Sources           []string // SourceCISA, SourceEU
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
			Sources:         []string{SourceCISA},
		})
	}
	if len(out) == 0 {
		return nil, feed.CatalogVersion, ErrEmptyFeed
	}
	return out, feed.CatalogVersion, nil
}

// ParseEU reads the EU list. It has no description and no version. Entries
// without a valid CVE ID are skipped; duplicates are merged.
func ParseEU(r io.Reader) ([]KEVEntry, string, error) {
	var feed []struct {
		CVEID             string   `json:"cveId"`
		EUVDID            string   `json:"euvdId"`
		VendorProject     string   `json:"vendorProject"`
		Product           string   `json:"product"`
		VulnerabilityName string   `json:"vulnerabilityName"`
		DateAdded         string   `json:"dateAdded"`
		Sources           []string `json:"sources"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxFeedBytes)).Decode(&feed); err != nil {
		return nil, "", fmt.Errorf("decode the EU list: %w", err)
	}
	seen := map[string]bool{}
	out := make([]KEVEntry, 0, len(feed))
	for _, v := range feed {
		id := strings.ToUpper(strings.TrimSpace(v.CVEID))
		if !cvePattern.MatchString(id) || seen[id] {
			continue
		}
		seen[id] = true
		e := KEVEntry{
			CVEID:             id,
			EUVDID:            clip(v.EUVDID, 50),
			VendorProject:     clip(v.VendorProject, 255),
			Product:           clip(v.Product, 255),
			VulnerabilityName: clip(v.VulnerabilityName, 500),
			DateAdded:         parseDate(v.DateAdded),
		}
		cisa := false
		eu := len(v.Sources) == 0
		for _, s := range v.Sources {
			if s == "cisa_kev" {
				cisa = true
			} else {
				eu = true // "eukev_kev", or a source added later
			}
		}
		if cisa {
			e.Sources = append(e.Sources, SourceCISA)
		}
		if eu {
			e.Sources = append(e.Sources, SourceEU)
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, "", ErrEmptyFeed
	}
	return out, "", nil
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

// FetchKEV reads CISA's catalog from an https:// URL, or from a file:// URL or
// plain path for air-gapped installations that mirror the feed.
func FetchKEV(ctx context.Context, client *http.Client, feedURL string) ([]KEVEntry, string, error) {
	return fetchFeed(ctx, client, feedURL, ParseKEV)
}

// FetchEU reads the EU list, from the same kinds of places.
func FetchEU(ctx context.Context, client *http.Client, feedURL string) ([]KEVEntry, string, error) {
	return fetchFeed(ctx, client, feedURL, ParseEU)
}

func fetchFeed(ctx context.Context, client *http.Client, feedURL string, parse func(io.Reader) ([]KEVEntry, string, error)) ([]KEVEntry, string, error) {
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
		return parse(resp.Body)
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
		return parse(f)
	default:
		return nil, "", fmt.Errorf("unsupported KEV feed URL scheme %q", u.Scheme)
	}
}
