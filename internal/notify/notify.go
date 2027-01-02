// Package notify delivers in-app notifications to the people who need to act
// on an event, and e-mails those who asked for it.
//
// An Event names a tenant, a category and a severity. Publish fans it out to
// one row per recipient: the users whose roles make the category theirs (or
// the one user an account event is about), less those whose preferences turn
// the category off or set a higher severity floor. A dedupe key makes the same
// event reach a user once. Connected browsers are told to refresh over the
// realtime channel; nothing about the event itself is broadcast.
package notify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Categories.
const (
	CategoryVulnerabilities = "vulnerabilities" // a scan found critical or high findings
	CategoryExploited       = "exploited"       // a CVE on a list of exploited vulnerabilities: CRA Art. 14 clock
	CategoryDownloads       = "downloads"       // the download gate refused an artifact
	CategorySignatures      = "signatures"      // a signature failed to verify, or could not be checked
	CategoryAudit           = "audit"           // the audit log failed its integrity check
	CategoryAccount         = "account"         // a change to the recipient's own account
	CategoryRetention       = "retention"       // a scheduled retention rule deleted versions, or failed
	CategoryPromotions      = "promotions"      // a build promotion waits for the recipient's approval
	CategoryStorage         = "storage"         // a file of a confined storage zone was uploaded elsewhere
	CategoryReleases        = "releases"        // a build in a stage no longer passes the stage's policy
	CategorySupport         = "support"         // the support of a released product version ends soon
)

// Categories lists every category in display order.
var Categories = []string{
	CategoryVulnerabilities, CategoryExploited, CategorySignatures,
	CategoryDownloads, CategoryPromotions, CategoryReleases, CategorySupport, CategoryStorage, CategoryRetention, CategoryAudit, CategoryAccount,
}

// Severities, lowest first.
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

var severityRank = map[string]int{SeverityInfo: 0, SeverityLow: 1, SeverityMedium: 2, SeverityHigh: 3, SeverityCritical: 4}

// ValidSeverity reports whether s is a known severity.
func ValidSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// AtLeast reports whether severity s reaches floor.
func AtLeast(s, floor string) bool { return severityRank[s] >= severityRank[floor] }

// audience is who receives a category's events: users holding any of these
// roles. Account events go to the one user they are about.
var audience = map[string][]string{
	CategoryVulnerabilities: {"admin", "super_admin", "security_admin", "artifact_admin", "developer"},
	CategorySignatures:      {"admin", "super_admin", "security_admin", "artifact_admin", "developer"},
	CategoryDownloads:       {"admin", "super_admin", "security_admin", "artifact_admin", "developer"},
	CategoryExploited:       {"admin", "super_admin", "security_admin", "auditor"},
	CategoryAudit:           {"admin", "super_admin", "security_admin", "auditor"},
	CategoryStorage:         {"admin", "super_admin", "security_admin"},
	CategorySupport:         {"admin", "super_admin", "security_admin"},
	CategoryRetention:       {"admin", "super_admin", "artifact_admin"},
	CategoryAccount:         nil,
	// Sent to the approvers of a stage (UserID set); release managers otherwise
	CategoryPromotions: {"admin", "super_admin", "artifact_admin"},
	// Sent to the project's team or the stage's approvers (UserID set); these otherwise
	CategoryReleases: {"admin", "super_admin", "security_admin", "artifact_admin"},
}

// Audience returns the roles that receive a category's events.
func Audience(category string) []string { return audience[category] }

// ValidCategory reports whether c is a known category.
func ValidCategory(c string) bool { _, ok := audience[c]; return ok }

// Event is one thing worth telling people about.
type Event struct {
	TenantID     uuid.UUID
	Category     string
	Severity     string
	Title        string
	Message      string
	Link         string     // where in the app to look, e.g. "artifact:<id>" or "tab:cra-reporting"
	ResourceType string     // e.g. "artifact"
	ResourceID   string     // e.g. the artifact ID
	DedupeKey    string     // the same key reaches a user once; empty: always deliver
	UserID       *uuid.UUID // the only recipient (account events); nil: the category's audience
}

const (
	maxTitle   = 300
	maxMessage = 4000
)

// validate checks an event and trims its text to the stored limits.
func (e *Event) validate() error {
	switch {
	case e.TenantID == uuid.Nil:
		return errors.New("notify: event has no tenant")
	case !ValidCategory(e.Category):
		return fmt.Errorf("notify: unknown category %q", e.Category)
	case !ValidSeverity(e.Severity):
		return fmt.Errorf("notify: unknown severity %q", e.Severity)
	case e.Category == CategoryAccount && e.UserID == nil:
		return errors.New("notify: an account event needs its user")
	case strings.TrimSpace(e.Title) == "":
		return errors.New("notify: event has no title")
	}
	e.Title = truncate(strings.TrimSpace(e.Title), maxTitle)
	e.Message = truncate(e.Message, maxMessage)
	e.ResourceID = fitKey(e.ResourceID, 100)
	e.DedupeKey = fitKey(e.DedupeKey, 200)
	e.Link = truncate(e.Link, 500)
	return nil
}

// fitKey shortens a key that is too long for its column. Files from remote repositories have their
// path in it. Different keys stay different.
func fitKey(key string, limit int) string {
	if len(key) <= limit {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return truncate(key, limit-33) + "~" + hex.EncodeToString(sum[:16])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// Preference is one user's choice for one category.
type Preference struct {
	InApp       bool   `json:"in_app"`
	Email       bool   `json:"email"`
	MinSeverity string `json:"min_severity"`
}

// Preferences maps category to Preference.
type Preferences map[string]Preference

// DefaultPreference is what a user gets for a category they never set.
// Everything shows in the app; e-mail is opt-in, because the urgent events
// (exploited vulnerabilities, audit failures, account changes) are already
// e-mailed to the people responsible.
func DefaultPreference(category string) Preference {
	p := Preference{InApp: true, MinSeverity: SeverityInfo}
	if category == CategoryVulnerabilities {
		p.MinSeverity = SeverityHigh
	}
	return p
}

// Resolve fills in defaults for every category.
func (p Preferences) Resolve() Preferences {
	out := make(Preferences, len(Categories))
	for _, c := range Categories {
		if v, ok := p[c]; ok && ValidSeverity(v.MinSeverity) {
			out[c] = v
		} else if ok {
			v.MinSeverity = DefaultPreference(c).MinSeverity
			out[c] = v
		} else {
			out[c] = DefaultPreference(c)
		}
	}
	return out
}

// Validate rejects unknown categories and severities.
func (p Preferences) Validate() error {
	for c, v := range p {
		if !ValidCategory(c) {
			return fmt.Errorf("unknown category %q", c)
		}
		if !ValidSeverity(v.MinSeverity) {
			return fmt.Errorf("unknown severity %q for %s", v.MinSeverity, c)
		}
	}
	return nil
}

// Wants reports whether a user with these settings gets the event in the app
// and also by e-mail. E-mail is an extra on top of the inbox, so an event
// that does not reach the inbox is not e-mailed either. Account events always
// reach the inbox: they are about the user's own sign-in.
func (p Preference) Wants(category, severity string) (inApp, email bool) {
	if category == CategoryAccount {
		return true, p.Email && AtLeast(severity, p.MinSeverity)
	}
	if !p.InApp || !AtLeast(severity, p.MinSeverity) {
		return false, false
	}
	return true, p.Email
}
