package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type captured struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func (c *captured) handler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.requests = append(c.requests, r)
		c.bodies = append(c.bodies, body)
		c.mu.Unlock()
		w.WriteHeader(status)
	}
}

func TestSendToSlackAndSignedWebhook(t *testing.T) {
	var slack, hook captured
	slackSrv := httptest.NewServer(slack.handler(http.StatusOK))
	defer slackSrv.Close()
	hookSrv := httptest.NewServer(hook.handler(http.StatusAccepted))
	defer hookSrv.Close()

	n := New(Config{SlackWebhookURL: slackSrv.URL, WebhookURL: hookSrv.URL, WebhookSecret: "s3cret"})
	ev := Event{Type: EventVulnerabilitiesFound, ArtifactName: "lodash", Version: "4.17.20", ArtifactType: "npm", Critical: 2, High: 1}
	if err := n.Send(context.Background(), ev); err != nil {
		t.Fatalf("Send: %v", err)
	}

	if len(slack.bodies) != 1 {
		t.Fatalf("slack requests = %d, want 1", len(slack.bodies))
	}
	var msg map[string]string
	json.Unmarshal(slack.bodies[0], &msg)
	if !strings.Contains(msg["text"], "lodash@4.17.20") || !strings.Contains(msg["text"], "*Critical:* 2") {
		t.Fatalf("slack text = %q", msg["text"])
	}

	if len(hook.bodies) != 1 {
		t.Fatalf("webhook requests = %d, want 1", len(hook.bodies))
	}
	req := hook.requests[0]
	if got := req.Header.Get("X-SecureStor-Event"); got != EventVulnerabilitiesFound {
		t.Fatalf("event header = %q", got)
	}
	if got, want := req.Header.Get("X-SecureStor-Signature"), "sha256="+Sign("s3cret", hook.bodies[0]); got != want {
		t.Fatalf("signature = %q, want %q", got, want)
	}
	var sent Event
	if err := json.Unmarshal(hook.bodies[0], &sent); err != nil || sent.Critical != 2 || sent.Time.IsZero() {
		t.Fatalf("webhook payload = %s (err %v)", hook.bodies[0], err)
	}
}

func TestSendReportsFailedDelivery(t *testing.T) {
	var hook captured
	srv := httptest.NewServer(hook.handler(http.StatusInternalServerError))
	defer srv.Close()

	err := New(Config{WebhookURL: srv.URL}).Send(context.Background(), Event{Type: EventDownloadBlocked})
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected a 500 delivery error, got %v", err)
	}
}

func TestNilNotifierIsSafe(t *testing.T) {
	n := New(Config{})
	if n != nil || n.Enabled() || n.ShouldAlert(5, 5) {
		t.Fatal("unconfigured notifier should be nil and disabled")
	}
	n.SendAsync(Event{})
	if err := n.Send(context.Background(), Event{}); err != nil {
		t.Fatal(err)
	}
}

func TestShouldAlertThreshold(t *testing.T) {
	critical := New(Config{WebhookURL: "https://example.invalid"})
	if critical.ShouldAlert(0, 3) || !critical.ShouldAlert(1, 0) {
		t.Fatal("default threshold is critical only")
	}
	high := New(Config{WebhookURL: "https://example.invalid", MinSeverity: "high"})
	if !high.ShouldAlert(0, 1) || high.ShouldAlert(0, 0) {
		t.Fatal("high threshold should include high findings")
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{"ALERT_WEBHOOK_URL": " https://hooks.example.com/x ", "ALERT_MIN_SEVERITY": "HIGH"}
	cfg := ConfigFromEnv(func(k, fb string) string {
		if v, ok := env[k]; ok {
			return v
		}
		return fb
	})
	if cfg.WebhookURL != "https://hooks.example.com/x" || cfg.MinSeverity != "high" || cfg.SlackWebhookURL != "" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if ConfigFromEnv(func(_, fb string) string { return fb }).MinSeverity != "critical" {
		t.Fatal("default min severity should be critical")
	}
}

func TestExploitedVulnerabilityAlertText(t *testing.T) {
	ev := Event{Type: EventExploitedVulnerability, CVE: "CVE-2024-3094", ArtifactName: "base-image", Version: "1.2",
		Reason: "XZ Utils backdoor", Source: "the EU list"}
	if s := EmailSubject(ev); !strings.Contains(s, "URGENT") || !strings.Contains(s, "CVE-2024-3094") || !strings.Contains(s, "base-image@1.2") {
		t.Errorf("subject: %q", s)
	}
	for _, text := range []string{PlainText(ev), SlackText(ev)} {
		if !strings.Contains(text, "CVE-2024-3094") || !strings.Contains(text, "24 hours") || !strings.Contains(text, "XZ Utils backdoor") ||
			!strings.Contains(text, "the EU list") {
			t.Errorf("text must name the CVE, the 24-hour duty and the KEV name: %q", text)
		}
	}
}
