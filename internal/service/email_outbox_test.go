package service

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOutboxBackoff(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}
	for i, w := range want {
		if got := outboxBackoff(i + 1); got != w {
			t.Errorf("attempt %d: %s, want %s", i+1, got, w)
		}
	}
	if outboxBackoff(30) != time.Hour {
		t.Error("backoff must cap at one hour")
	}
}

func TestPlainToHTMLEscapes(t *testing.T) {
	out := PlainToHTML("Hi <script>alert(1)</script>\n\nline")
	if strings.Contains(out, "<script>") || !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("not escaped: %s", out)
	}
}

func TestEnqueueRejectsHeaderInjection(t *testing.T) {
	o := &EmailOutbox{}
	for _, to := range []string{"", "no-at", "a@b.c\r\nBcc: x@y.z", "a@b.c, d@e.f"} {
		if err := o.Enqueue(nil, Message{To: to, Subject: "s", Text: "t"}); err == nil {
			t.Errorf("recipient %q accepted", to)
		}
	}
}

func TestUnconfiguredEmailIsAnErrorNotAPrint(t *testing.T) {
	s := NewEmailService(EmailConfig{SMTPPort: 587})
	if s.Configured() {
		t.Fatal("no host must mean not configured")
	}
	err := s.SendMessage([16]byte{}, "a@example.com", "subject", "<p>x</p>", "secret-link")
	if !errors.Is(err, ErrEmailNotConfigured) {
		t.Fatalf("err = %v", err)
	}
	if maskAddress("alice@example.com") != "a***@example.com" {
		t.Error("maskAddress")
	}
}

func TestInviteTokenHash(t *testing.T) {
	h := HashInviteToken("abc")
	if len(h) != 64 || h == "abc" || h != HashInviteToken("abc") {
		t.Fatal("hash must be deterministic sha256 hex")
	}
}
