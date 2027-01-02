// Package alerts sends real-time security alerts to Slack and to a generic
// HTTPS webhook.
//
// Configuration (environment):
//
//	ALERT_SLACK_WEBHOOK_URL  Slack incoming-webhook URL
//	ALERT_WEBHOOK_URL        any HTTPS endpoint; receives the Event as JSON
//	ALERT_WEBHOOK_SECRET     if set, each webhook request carries
//	                         X-SecureStor-Signature: sha256=<HMAC-SHA256 of the body>
//	ALERT_EMAIL_TO           comma-separated addresses that receive alerts by email
//	                         (sent through the configured SMTP server)
//	ALERT_MIN_SEVERITY       critical (default) | high: lowest severity that triggers a scan alert
package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Event types.
const (
	EventVulnerabilitiesFound = "scan.vulnerabilities_found"
	EventDownloadBlocked      = "download.blocked"
	// EventAuditIntegrity: the audit log failed verification (entries
	// changed, removed or the newest ones deleted)
	EventAuditIntegrity = "audit.integrity_failed"
	// EventExploitedVulnerability: an artifact's latest scan contains a CVE in
	// CISA's or the EU's list of exploited vulnerabilities. Under the EU Cyber
	// Resilience Act (Art. 14) an early warning is due within 24 hours of
	// becoming aware of an actively exploited vulnerability in a product.
	EventExploitedVulnerability = "vulnerability.exploited"
)

// EmailSender delivers an alert by email; set with SetEmailSender.
type EmailSender func(ctx context.Context, to []string, subject, text string) error

// Config selects where alerts go.
type Config struct {
	SlackWebhookURL string
	WebhookURL      string
	WebhookSecret   string
	EmailTo         []string
	MinSeverity     string // "critical" or "high"
	Timeout         time.Duration
}

// ConfigFromEnv reads the ALERT_* settings. lookup has the signature of
// config.GetEnvWithFallback.
func ConfigFromEnv(lookup func(key, fallback string) string) Config {
	min := strings.ToLower(strings.TrimSpace(lookup("ALERT_MIN_SEVERITY", "critical")))
	if min != "high" {
		min = "critical"
	}
	return Config{
		SlackWebhookURL: strings.TrimSpace(lookup("ALERT_SLACK_WEBHOOK_URL", "")),
		WebhookURL:      strings.TrimSpace(lookup("ALERT_WEBHOOK_URL", "")),
		WebhookSecret:   lookup("ALERT_WEBHOOK_SECRET", ""),
		EmailTo:         splitList(lookup("ALERT_EMAIL_TO", "")),
		MinSeverity:     min,
		Timeout:         10 * time.Second,
	}
}

// Event is one security alert.
type Event struct {
	Type         string    `json:"type"`
	TenantID     string    `json:"tenant_id,omitempty"`
	ArtifactID   string    `json:"artifact_id,omitempty"`
	ArtifactName string    `json:"artifact_name,omitempty"`
	Version      string    `json:"version,omitempty"`
	ArtifactType string    `json:"artifact_type,omitempty"`
	Critical     int       `json:"critical"`
	High         int       `json:"high"`
	Medium       int       `json:"medium"`
	Low          int       `json:"low"`
	Reason       string    `json:"reason,omitempty"`
	New          []string  `json:"new,omitempty"` // EventVulnerabilitiesFound: the findings no earlier scan had
	CVE          string    `json:"cve,omitempty"`
	Source       string    `json:"source,omitempty"` // the list that names the CVE as exploited
	Time         time.Time `json:"time"`

	// EventExploitedVulnerability only: every artifact the alert is about (the
	// fields above describe the first) and the product releases that contain them.
	Artifacts []Artifact `json:"artifacts,omitempty"`
	Products  []Product  `json:"products,omitempty"`
}

// Notifier delivers events. A nil *Notifier is valid and sends nothing.
type Notifier struct {
	cfg    Config
	client *http.Client
	email  EmailSender
}

// SetEmailSender connects the email destination (ALERT_EMAIL_TO).
func (n *Notifier) SetEmailSender(fn EmailSender) {
	if n != nil {
		n.email = fn
	}
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// New creates a Notifier. It returns nil when no destination is configured.
func New(cfg Config) *Notifier {
	if cfg.SlackWebhookURL == "" && cfg.WebhookURL == "" && len(cfg.EmailTo) == 0 {
		return nil
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Notifier{cfg: cfg, client: &http.Client{Timeout: cfg.Timeout}}
}

// Enabled reports whether any destination is configured.
func (n *Notifier) Enabled() bool { return n != nil }

// ShouldAlert reports whether scan findings reach ALERT_MIN_SEVERITY.
func (n *Notifier) ShouldAlert(critical, high int) bool {
	if n == nil {
		return false
	}
	if n.cfg.MinSeverity == "high" {
		return critical > 0 || high > 0
	}
	return critical > 0
}

// SendAsync delivers ev in the background and logs failures.
func (n *Notifier) SendAsync(ev Event) {
	if n == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*n.cfg.Timeout)
		defer cancel()
		if err := n.Send(ctx, ev); err != nil {
			slog.WarnContext(ctx, "alert delivery failed", "component", "alerts", "alert_type", ev.Type, "error", err)
		}
	}()
}

// Send delivers ev to every configured destination.
func (n *Notifier) Send(ctx context.Context, ev Event) error {
	if n == nil {
		return nil
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}

	var errs []error
	if n.cfg.SlackWebhookURL != "" {
		body, _ := json.Marshal(map[string]string{"text": SlackText(ev)})
		if err := n.post(ctx, n.cfg.SlackWebhookURL, body, nil); err != nil {
			errs = append(errs, fmt.Errorf("slack: %w", err))
		}
	}
	if n.cfg.WebhookURL != "" {
		body, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		headers := map[string]string{"X-SecureStor-Event": ev.Type}
		if n.cfg.WebhookSecret != "" {
			headers["X-SecureStor-Signature"] = "sha256=" + Sign(n.cfg.WebhookSecret, body)
		}
		if err := n.post(ctx, n.cfg.WebhookURL, body, headers); err != nil {
			errs = append(errs, fmt.Errorf("webhook: %w", err))
		}
	}
	if len(n.cfg.EmailTo) > 0 {
		if n.email == nil {
			errs = append(errs, errors.New("email: ALERT_EMAIL_TO is set but no SMTP server is configured"))
		} else if err := n.email(ctx, n.cfg.EmailTo, EmailSubject(ev), PlainText(ev)); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	return errors.Join(errs...)
}

// EmailSubject is the subject line of an alert email.
func EmailSubject(ev Event) string {
	switch ev.Type {
	case EventDownloadBlocked:
		return "[SecureStor] Download blocked: " + artifactLabel(ev)
	case EventAuditIntegrity:
		return "[SecureStor] URGENT: audit log integrity check failed"
	case EventExploitedVulnerability:
		return fmt.Sprintf("[SecureStor] URGENT: actively exploited %s in %s", ev.CVE, ExploitedIn(ev))
	default:
		return fmt.Sprintf("[SecureStor] Vulnerabilities found in %s (%d critical, %d high)", artifactLabel(ev), ev.Critical, ev.High)
	}
}

// PlainText renders an event for email.
func PlainText(ev Event) string {
	var b strings.Builder
	switch ev.Type {
	case EventDownloadBlocked:
		fmt.Fprintf(&b, "SecureStor blocked a download.\n\nArtifact: %s\nReason: %s\n", artifactLabel(ev), ev.Reason)
	case EventAuditIntegrity:
		fmt.Fprintf(&b, "The audit log failed its integrity check. Entries may have been changed or deleted.\n\n%s\n\n"+
			"Run the verification (GET /api/v1/audit/integrity/verify) and compare with your SIEM copy.\n", ev.Reason)
	case EventExploitedVulnerability:
		fmt.Fprintf(&b, "An artifact contains a vulnerability that is being exploited in the wild "+
			"(%s).\n\nVulnerability: %s\nArtifact: %s\n%s\n\n%s\n\n"+
			"If a product is affected, the EU Cyber Resilience Act (Art. 14) requires an early warning "+
			"within 24 hours of becoming aware. Review it in SecureStor under Compliance > CRA Reporting: "+
			"open a CRA report or dismiss it with a justification.\n", ev.Source, ev.CVE, ArtifactList(ev), ev.Reason, ProductsText(ev))
	default:
		fmt.Fprintf(&b, "SecureStor found vulnerabilities.\n\nArtifact: %s\nCritical: %d  High: %d  Medium: %d  Low: %d\n",
			artifactLabel(ev), ev.Critical, ev.High, ev.Medium, ev.Low)
		if len(ev.New) > 0 {
			fmt.Fprintf(&b, "New: %s\n", newFindings(ev))
		}
	}
	if ev.TenantID != "" {
		fmt.Fprintf(&b, "Tenant: %s\n", ev.TenantID)
	}
	t := ev.Time
	if t.IsZero() {
		t = time.Now().UTC()
	}
	fmt.Fprintf(&b, "Time: %s\n", t.UTC().Format(time.RFC3339))
	return b.String()
}

func (n *Notifier) post(ctx context.Context, url string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SecureStor-Alerts/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}

// Sign returns the hex HMAC-SHA256 of body, for receivers to verify.
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func artifactLabel(ev Event) string {
	name := ev.ArtifactName
	if name == "" {
		name = ev.ArtifactID
	}
	if ev.Version != "" {
		name += "@" + ev.Version
	}
	if ev.ArtifactType != "" {
		name += " (" + ev.ArtifactType + ")"
	}
	return name
}

// newFindings lists the first of what is new.
func newFindings(ev Event) string {
	const most = 10
	if len(ev.New) <= most {
		return strings.Join(ev.New, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(ev.New[:most], ", "), len(ev.New)-most)
}

// SlackText renders an event as a Slack message.
func SlackText(ev Event) string {
	name := artifactLabel(ev)

	switch ev.Type {
	case EventAuditIntegrity:
		return ":rotating_light: *SecureStor audit log integrity check failed*\n" + ev.Reason
	case EventDownloadBlocked:
		return fmt.Sprintf(":no_entry: *SecureStor blocked a download*\n*Artifact:* %s\n*Reason:* %s", name, ev.Reason)
	case EventExploitedVulnerability:
		return fmt.Sprintf(":rotating_light: *Actively exploited %s in %s*\n%s\nListed in %s.\n*Artifact:* %s\n%s\nCRA Art. 14: early warning due within 24 hours of awareness. Review under CRA Reporting.",
			ev.CVE, ExploitedIn(ev), ev.Reason, ev.Source, ArtifactList(ev), ProductsText(ev))
	default:
		text := fmt.Sprintf(":rotating_light: *SecureStor found vulnerabilities*\n*Artifact:* %s\n*Critical:* %d  *High:* %d  *Medium:* %d  *Low:* %d",
			name, ev.Critical, ev.High, ev.Medium, ev.Low)
		if len(ev.New) > 0 {
			text += "\n*New:* " + newFindings(ev)
		}
		return text
	}
}
