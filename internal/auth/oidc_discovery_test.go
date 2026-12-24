package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewOIDCProviderUsesInternalURLForDiscovery(t *testing.T) {
	const publicIssuer = "http://public.invalid:8090/realms/test"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/test/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":"%s/token","jwks_uri":"%s/jwks"}`,
			publicIssuer, "http://public.invalid:8090/auth", "http://internal", "http://internal")
	}))
	defer server.Close()

	if _, err := NewOIDCProvider(context.Background(), publicIssuer); err == nil {
		t.Fatal("expected discovery of an unreachable public issuer to fail without a mapping")
	}

	t.Setenv(OIDCInternalURLMapEnv, "http://public.invalid:8090="+server.URL)
	provider, err := NewOIDCProvider(context.Background(), publicIssuer)
	if err != nil {
		t.Fatalf("discovery through internal URL failed: %v", err)
	}
	if got := provider.Endpoint().AuthURL; got != "http://public.invalid:8090/auth" {
		t.Fatalf("browser-facing endpoint should keep the public host, got %s", got)
	}
}
