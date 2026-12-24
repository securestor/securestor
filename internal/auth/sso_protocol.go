package auth

import (
	"context"
	"errors"

	"github.com/securestor/securestor/internal/models"
)

// SSOProtocol is a sign-in protocol other than OIDC that a module adds, such as
// SAML: the browser goes to the identity provider and comes back with a signed
// answer. The service keeps the login state (single use, ten minutes) and
// creates or updates the account; the protocol only knows its own messages.
type SSOProtocol interface {
	// Validate checks a provider's settings before they are stored.
	Validate(provider *models.SSOProviderConfig) error
	// AuthURL is where the browser goes. state must come back unchanged; nonce
	// is known to this login only and must be tied to the answer.
	AuthURL(provider *models.SSOProviderConfig, state, nonce string) (string, error)
	// Authenticate verifies the identity provider's answer to the login with
	// this nonce and returns who signed in. An error refuses the login.
	Authenticate(ctx context.Context, provider *models.SSOProviderConfig, answer, nonce string) (*models.SSOAuthenticationResult, error)
}

// ErrProtocolNotInstalled means this build cannot sign users in with the
// provider's protocol.
var ErrProtocolNotInstalled = errors.New("this SecureStor image does not contain the provider's sign-in protocol")

// AddProtocol adds a sign-in protocol for a provider type. Call it before the
// server starts.
func (s *SSOService) AddProtocol(providerType string, p SSOProtocol) {
	if s.protocols == nil {
		s.protocols = map[string]SSOProtocol{}
	}
	s.protocols[providerType] = p
}

func (s *SSOService) protocol(providerType string) (SSOProtocol, error) {
	if p, ok := s.protocols[providerType]; ok {
		return p, nil
	}
	return nil, ErrProtocolNotInstalled
}
