package auth

import (
	"time"

	"context"
	"github.com/securestor/securestor/internal/netguard"
	"os"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// OIDCInternalURLMapEnv maps a public issuer prefix to a URL the API can reach,
// as comma-separated "public=internal" pairs, for example
// "http://localhost:8090=http://keycloak:8080". Discovery and key fetches use the
// internal URL while the issuer still has to equal the public one in tokens.
const OIDCInternalURLMapEnv = "SSO_OIDC_INTERNAL_URL_MAP"

// internalIssuerURL returns the URL used to reach issuer from this server.
func internalIssuerURL(issuer string) string {
	for _, pair := range strings.Split(os.Getenv(OIDCInternalURLMapEnv), ",") {
		public, internal, ok := strings.Cut(strings.TrimSpace(pair), "=")
		public, internal = strings.TrimRight(public, "/"), strings.TrimRight(internal, "/")
		if ok && public != "" && internal != "" && strings.HasPrefix(issuer, public) {
			return internal + strings.TrimPrefix(issuer, public)
		}
	}
	return issuer
}

// NewOIDCProvider performs OIDC discovery for issuer, honoring OIDCInternalURLMapEnv.
func NewOIDCProvider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	if internal := internalIssuerURL(issuer); internal != issuer {
		return oidc.NewProvider(oidc.InsecureIssuerURLContext(ctx, issuer), internal)
	}
	return oidc.NewProvider(GuardedContext(ctx, issuer), issuer)
}

var oidcClient = netguard.FromEnv().HTTPClient(15 * time.Second)

// GuardedContext makes OIDC and OAuth2 calls made with the returned context
// (discovery, token exchange, keys, user info) refuse internal addresses.
// A tenant administrator types the issuer URL, so without this it could be
// pointed at the metadata service or internal hosts. Issuers mapped by the
// operator in OIDCInternalURLMapEnv, and hosts in netguard.AllowEnv, are
// trusted.
func GuardedContext(ctx context.Context, issuer string) context.Context {
	if internalIssuerURL(issuer) != issuer {
		return ctx
	}
	return oidc.ClientContext(ctx, oidcClient)
}
