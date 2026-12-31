package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/gomail.v2"

	"github.com/securestor/securestor/internal/netguard"
)

// mailServer answers each command with what answers has for it, else with "yes".
// The answer "silence" is none, and "hangup" ends the connection.
func mailServer(t *testing.T, answers map[string]string) (port int, got chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, "220 hello\r\n")
		in, message, data := bufio.NewReader(conn), "", false
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			command, answer := strings.ToUpper(strings.Fields(line + " .")[0]), "250 ok"
			if data {
				if message += line; line != ".\r\n" {
					continue
				}
				data, command = false, "END"
				got <- message
			} else if command == "DATA" {
				data, answer = true, "354 go on"
			}
			if a := answers[command]; a != "" {
				answer = a
			}
			switch answer {
			case "silence":
				continue
			case "hangup":
				return
			}
			fmt.Fprint(conn, answer+"\r\n")
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestSendOne(t *testing.T) {
	old := tenantMailTimeout
	tenantMailTimeout = 300 * time.Millisecond
	t.Cleanup(func() { tenantMailTimeout = old })
	reply := "psirt@acme.example"
	config := &SMTPConfiguration{FromEmail: "security@acme.example", FromName: "ACME", ReplyToEmail: &reply}
	m := TenantMessage{ID: uuid.New(), To: "anna@customer.example", Subject: "Notice\r\nBcc: x@y.example", Text: "Update now", Unsubscribe: "https://s.example/u/1"}
	send := func(port int) error {
		dialer := gomail.NewDialer("127.0.0.1", port, "", "")
		dialer.LocalName = "securestor"
		return sendOne(context.Background(), dialer, config, m)
	}

	port, got := mailServer(t, nil)
	if err := send(port); err != nil {
		t.Fatal(err)
	}
	text := <-got
	for _, want := range []string{"From: \"ACME\" <security@acme.example>", "To: anna@customer.example", "Reply-To: psirt@acme.example",
		"List-Unsubscribe: <https://s.example/u/1>", "List-Unsubscribe-Post: List-Unsubscribe=One-Click", "Message-ID: <" + m.ID.String() + "@acme.example>", "Update now"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
	if strings.Contains(text, "\nBcc:") {
		t.Errorf("a header was slipped in:\n%s", text)
	}

	for name, x := range map[string]struct {
		answers map[string]string
		want    error
	}{
		"unknown customer":      {map[string]string{"RCPT": "550 no such user"}, ErrMailRefused},
		"message refused":       {map[string]string{"END": "554 spam"}, ErrMailRefused},
		"try later":             {map[string]string{"RCPT": "451 later"}, nil},
		"no answer at the end":  {map[string]string{"END": "silence"}, ErrMailUnknown},
		"broken off at the end": {map[string]string{"END": "hangup"}, ErrMailUnknown},
		"does not want to talk": {map[string]string{"EHLO": "554 no", "HELO": "554 no"}, ErrMailServer},
	} {
		port, _ := mailServer(t, x.answers)
		err := send(port)
		if err == nil || x.want != nil && !errors.Is(err, x.want) {
			t.Errorf("%s: %v", name, err)
		}
		for _, other := range []error{ErrMailRefused, ErrMailUnknown, ErrMailServer} {
			if other != x.want && errors.Is(err, other) {
				t.Errorf("%s: also %v", name, other)
			}
		}
	}
	if err := send(1); !errors.Is(err, ErrMailServer) {
		t.Errorf("nobody there: %v", err)
	}
}

// Without its own server, a tenant does not send through the installation's.
func TestSendAsTenantNeedsItsOwnServer(t *testing.T) {
	port, got := mailServer(t, nil)
	s := NewEmailService(EmailConfig{SMTPHost: "127.0.0.1", SMTPPort: port, FromEmail: "platform@s.example"})
	if err := s.SendAsTenant(t.Context(), uuid.New(), TenantMessage{To: "a@b.example"}); !errors.Is(err, ErrNoTenantServer) {
		t.Errorf("%v", err)
	}
	if from, err := s.TenantSender(t.Context(), uuid.New()); from != "" || err != nil {
		t.Errorf("%q %v", from, err)
	}
	select {
	case m := <-got:
		t.Errorf("sent anyway: %s", m)
	default:
	}
}

// With the settings as they are stored.
func TestSendAsTenantWithStoredSettings(t *testing.T) {
	db := retentionTestDB(t)
	old := smtpGuard
	smtpGuard = netguard.Parse("localhost")
	t.Cleanup(func() { smtpGuard = old })

	var tenant uuid.UUID
	if err := db.QueryRow(`INSERT INTO tenants (name, slug) VALUES ($1, $1) RETURNING tenant_id`, "mail-"+uuid.NewString()[:8]).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM tenants WHERE tenant_id = $1`, tenant) })
	port, got := mailServer(t, nil)
	s := NewEmailService(EmailConfig{SMTPHost: "platform.example", SMTPPort: 25, FromEmail: "platform@s.example"})
	s.SetDatabase(db, strings.Repeat("k", 32))
	config := &SMTPConfiguration{TenantID: tenant, SMTPHost: "localhost", SMTPPort: port, SMTPUsername: "u", SMTPPassword: "p", SMTPEncryption: "tls", FromEmail: "security@acme.example", FromName: "ACME"}
	if err := s.GetSMTPService().CreateConfiguration(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if err := s.SendAsTenant(t.Context(), tenant, TenantMessage{To: "a@b.example"}); !errors.Is(err, ErrNoTenantServer) {
		t.Errorf("switched off: %v", err)
	}
	config.IsEnabled = true
	if err := s.GetSMTPService().CreateConfiguration(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if from, err := s.TenantSender(t.Context(), tenant); from != "security@acme.example" || err != nil {
		t.Errorf("%q %v", from, err)
	}
	if err := s.SendAsTenant(t.Context(), tenant, TenantMessage{ID: uuid.New(), To: "a@b.example", Subject: "Notice", Text: "Update now"}); err != nil {
		t.Fatal(err)
	}
	if text := <-got; !strings.Contains(text, "From: \"ACME\" <security@acme.example>") || !strings.Contains(text, "Update now") {
		t.Errorf("%s", text)
	}
}
