package service

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/securestor/securestor/internal/notify"
)

// Notifier emails users about security-relevant changes to their account,
// through the outbox. Notices are informational: a failure to queue one is
// logged and never fails the action that caused it.
type Notifier struct {
	outbox  *EmailOutbox
	users   *UserManagementService
	baseURL string
	inApp   *notify.Service
}

// SetInApp also puts each notice in the user's in-app inbox.
func (n *Notifier) SetInApp(s *notify.Service) {
	if n != nil {
		n.inApp = s
	}
}

// NewNotifier creates the notifier. A nil outbox disables notices.
func NewNotifier(outbox *EmailOutbox, users *UserManagementService, baseURL string) *Notifier {
	return &Notifier{outbox: outbox, users: users, baseURL: strings.TrimRight(baseURL, "/")}
}

func (n *Notifier) toUser(ctx context.Context, userID uuid.UUID, kind, subject, body string) {
	if n == nil || n.users == nil {
		return
	}
	u, err := n.users.GetUserByID(ctx, userID)
	if err != nil || u == nil {
		return
	}
	n.inApp.Publish(notify.Event{
		TenantID: u.TenantID, Category: notify.CategoryAccount, Severity: notify.SeverityHigh,
		Title: subject, Message: body, Link: "tab:profile", UserID: &userID,
	})
	if n.outbox == nil || strings.TrimSpace(u.Email) == "" {
		return
	}
	name := u.Username
	if u.FirstName != nil && *u.FirstName != "" {
		name = *u.FirstName
	}
	text := fmt.Sprintf("Hello %s,\n\n%s\n\nTime: %s\nSign in: %s\n\nIf this was not you, contact your administrator at once.",
		name, body, time.Now().UTC().Format("2006-01-02 15:04 UTC"), n.baseURL)
	if err := n.outbox.Enqueue(ctx, Message{TenantID: u.TenantID, To: u.Email, Subject: "[" + productName() + "] " + subject, Text: text, Kind: kind}); err != nil {
		slog.WarnContext(ctx, "notice email not queued", "component", "email", "kind", kind, "user_id", userID, "error", err)
	}
}

// PasswordChanged tells a user their password was changed.
func (n *Notifier) PasswordChanged(ctx context.Context, userID uuid.UUID, ip string) {
	n.toUser(ctx, userID, "security.password_changed", "Your password was changed",
		fmt.Sprintf("The password of your account was changed (from %s). All other sessions were signed out.", orUnknown(ip)))
}

// MFAChanged tells a user about a change to their two-step verification
// (turned off, recovery code used).
func (n *Notifier) MFAChanged(ctx context.Context, userID uuid.UUID, subject, body string) {
	n.toUser(ctx, userID, "security.mfa_changed", subject, body)
}

// SessionsRevoked tells a user they were signed out everywhere.
func (n *Notifier) SessionsRevoked(ctx context.Context, userID uuid.UUID, byAdmin bool) {
	body := "You signed out of all sessions on every device."
	if byAdmin {
		body = "An administrator signed you out of all sessions on every device. Sign in again to continue."
	}
	n.toUser(ctx, userID, "security.sessions_revoked", "You were signed out everywhere", body)
}

// AccountDeactivated tells a user their account was disabled.
func (n *Notifier) AccountDeactivated(ctx context.Context, userID uuid.UUID) {
	n.toUser(ctx, userID, "security.account_deactivated", "Your account was deactivated",
		"An administrator deactivated your account. You can no longer sign in; contact your administrator if this is unexpected.")
}

// RoleChanged tells a user their access changed.
func (n *Notifier) RoleChanged(ctx context.Context, userID uuid.UUID, change string) {
	n.toUser(ctx, userID, "security.role_changed", "Your access was changed", "Your roles were changed: "+change+".")
}

// APIKeyCreated tells a user an API key was created on their account.
func (n *Notifier) APIKeyCreated(ctx context.Context, userID uuid.UUID, keyName string) {
	n.toUser(ctx, userID, "security.api_key_created", "A new API key was created",
		fmt.Sprintf("An API key named %q was created for your account.", keyName))
}

// InviteAccepted tells the inviter that their invitation was used.
func (n *Notifier) InviteAccepted(ctx context.Context, inviterID uuid.UUID, newUsername, email string) {
	n.toUser(ctx, inviterID, "account.invite_accepted", "Your invitation was accepted",
		fmt.Sprintf("%s accepted your invitation and created the account %q.", email, newUsername))
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown address"
	}
	return s
}

// LegalHold tells a user about a legal hold they placed or are part of
// (a release asked for, confirmed or withdrawn).
func (n *Notifier) LegalHold(ctx context.Context, userID uuid.UUID, subject, body string) {
	n.toUser(ctx, userID, "compliance.legal_hold", subject, body)
}

// Compliance tells a user about a compliance request they made (an erasure
// approved, rejected, completed or failed).
func (n *Notifier) Compliance(ctx context.Context, userID uuid.UUID, subject, body string) {
	n.toUser(ctx, userID, "compliance.request", subject, body)
}
