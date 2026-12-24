package service

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestInviteEmailProblem(t *testing.T) {
	if InviteEmailProblem(nil) != "" {
		t.Fatal("no error, no problem")
	}
	notConfigured := InviteEmailProblem(fmt.Errorf("send: %w", ErrEmailNotConfigured))
	if !strings.Contains(notConfigured, "not configured") {
		t.Fatalf("not configured: %q", notConfigured)
	}
	smtp := InviteEmailProblem(errors.New("535 5.7.8 auth failed for svc-mail@corp.example on smtp.corp.example:587"))
	if !strings.Contains(smtp, "did not accept") {
		t.Fatalf("SMTP failure: %q", smtp)
	}
	for _, leak := range []string{"smtp.corp.example", "svc-mail", "535"} {
		if strings.Contains(smtp, leak) {
			t.Fatalf("SMTP detail %q leaked into %q", leak, smtp)
		}
	}
}
