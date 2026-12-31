package service

import (
	"context"
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/gomail.v2"
)

// Why SendAsTenant did not send. Any other error: the server said to try again.
var (
	ErrNoTenantServer = errors.New("this tenant has no mail server of its own: set one up under Settings > Email")
	// ErrMailServer: the server could not be reached, or refused the sign-in. No message gets through now.
	ErrMailServer = errors.New("the mail server cannot be used")
	// ErrMailRefused: the server refused this message for good.
	ErrMailRefused = errors.New("the mail server refused the message")
	// ErrMailUnknown: the connection broke or there was no answer. The message may have been sent.
	ErrMailUnknown = errors.New("the mail server did not answer, so the message may or may not have been sent")
)

// tenantMailTimeout is for one message, with connecting.
var tenantMailTimeout = time.Minute

// TenantMessage is a message that a tenant sends to its own customers.
type TenantMessage struct {
	ID          uuid.UUID // the same for every try, so that a mail server can tell a second copy
	To          string    // one address
	Subject     string
	Text        string
	Unsubscribe string // https address that takes a POST (RFC 8058); may be empty
}

// TenantSender returns the address that a tenant's own mail server sends from;
// empty if the tenant has none.
func (s *EmailService) TenantSender(ctx context.Context, tenantID uuid.UUID) (string, error) {
	config, err := s.tenantServer(ctx, tenantID)
	if errors.Is(err, ErrNoTenantServer) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return config.FromEmail, nil
}

func (s *EmailService) tenantServer(ctx context.Context, tenantID uuid.UUID) (*SMTPConfiguration, error) {
	if s.smtpService == nil {
		return nil, ErrNoTenantServer
	}
	config, err := s.smtpService.GetConfiguration(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if config == nil || !config.IsEnabled || !strings.Contains(config.FromEmail, "@") {
		return nil, ErrNoTenantServer
	}
	return config, nil
}

// SendAsTenant sends one message through the tenant's own mail server, and never
// through the installation's: customers must not get a tenant's mail from somebody else.
func (s *EmailService) SendAsTenant(ctx context.Context, tenantID uuid.UUID, m TenantMessage) error {
	config, err := s.tenantServer(ctx, tenantID)
	if err != nil {
		return err
	}
	dialer, err := TenantSMTPDialer(ctx, config)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMailServer, err)
	}
	if err := sendOne(ctx, dialer, config, m); err != nil {
		return err
	}
	_ = s.smtpService.IncrementEmailCount(ctx, tenantID)
	return nil
}

func sendOne(ctx context.Context, dialer *gomail.Dialer, config *SMTPConfiguration, m TenantMessage) error {
	msg := gomail.NewMessage()
	msg.SetHeader("From", msg.FormatAddress(config.FromEmail, config.FromName))
	msg.SetHeader("To", m.To)
	if config.ReplyToEmail != nil && *config.ReplyToEmail != "" {
		msg.SetHeader("Reply-To", *config.ReplyToEmail)
	}
	msg.SetHeader("Subject", m.Subject)
	msg.SetHeader("Message-ID", "<"+m.ID.String()+config.FromEmail[strings.LastIndexByte(config.FromEmail, '@'):]+">")
	if m.Unsubscribe != "" {
		msg.SetHeader("List-Unsubscribe", "<"+m.Unsubscribe+">")
		msg.SetHeader("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
	}
	msg.SetBody("text/plain", m.Text)

	// gomail cannot be interrupted: after the timeout, its connection is left to end by itself
	ctx, cancel := context.WithTimeout(ctx, tenantMailTimeout)
	defer cancel()
	connected, done := make(chan struct{}), make(chan error, 1)
	go func() {
		conn, err := dialer.Dial()
		if err != nil {
			done <- fmt.Errorf("%w: %w", ErrMailServer, err)
			return
		}
		close(connected)
		err = conn.Send(config.FromEmail, []string{m.To}, msg)
		done <- err
		_ = conn.Close()
	}()
	select {
	case <-ctx.Done():
		select {
		case <-connected:
			return ErrMailUnknown
		default:
			return fmt.Errorf("%w: no answer", ErrMailServer)
		}
	case err := <-done:
		var answer *textproto.Error
		switch {
		case err == nil, errors.Is(err, ErrMailServer):
			return err
		case errors.As(err, &answer) && answer.Code >= 500:
			return fmt.Errorf("%w: %w", ErrMailRefused, err)
		case errors.As(err, &answer):
			return err
		default:
			return fmt.Errorf("%w: %w", ErrMailUnknown, err)
		}
	}
}
