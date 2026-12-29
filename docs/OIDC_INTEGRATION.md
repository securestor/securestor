# OpenID Connect single sign-on

SecureStor signs users in through any OpenID Connect provider, such as Keycloak,
Microsoft Entra ID, Okta or Google Workspace. Each tenant sets up its own provider in
the web interface; there are no environment variables for the client ID or secret.
For SAML, see [SAML_SSO.md](SAML_SSO.md).

## 1. Register SecureStor with the identity provider

Create a confidential web client that uses the authorization code flow, with this
redirect URL:

```
<PUBLIC_URL>/api/v1/auth/sso/callback
```

`PUBLIC_URL` is a setting of the API server and must be the URL users reach
SecureStor on. The default is `http://localhost:8080`.

## 2. Create the provider in SecureStor

Admin → SSO → Add provider → Protocol **OIDC (OpenID Connect)**, then fill in:

| Field | Value |
|---|---|
| Issuer URL | The provider's issuer, for example `https://login.microsoftonline.com/<tenant-id>/v2.0`. SecureStor finds the other endpoints from it. |
| Client ID, Client Secret | From step 1 |
| Scopes | `openid, profile, email`, plus `groups` if the provider needs it to send groups |
| Default role | The role of new accounts that no role mapping covers |
| Role mappings | Optional: identity provider group → SecureStor role |
| Allowed domains | Optional: only these e-mail domains may sign in |

Enable the provider, and it appears on the tenant's sign-in page.

### Accounts and roles

- With automatic provisioning on, the first sign-in creates the account. With it off,
  only users who already signed in through this provider can sign in.
- The `groups` and `roles` claims are used for role mappings. With role mappings, the
  identity provider decides the role at every sign-in: a user who leaves a mapped group
  falls back to the default role. Without them, the default role is used only once, and
  a role an administrator gives in SecureStor stays.

[ACCESS_CONTROL.md](ACCESS_CONTROL.md) describes what each role may do.

## 3. Reaching the identity provider

The server refuses to connect to private and other internal addresses. If your
identity provider is internal, allow it:

```bash
OUTBOUND_ALLOW_PRIVATE=idp.corp.example
```

If the server must use a different address from the one browsers use, for example
inside a container network, map the public issuer to the internal one:

```bash
SSO_OIDC_INTERNAL_URL_MAP=https://idp.example.com=http://keycloak:8080
```

## Security behaviour

- Sign-in uses the authorization code flow with PKCE (S256), a state value bound to the
  browser by an HttpOnly cookie, and a nonce checked in the ID token.
- An e-mail address that the provider reports as unverified is refused.
- **Require MFA** refuses a sign-in unless the ID token says that a second factor was
  used.
- After sign-in, the browser returns only to the SecureStor host or its subdomains.

## Endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/auth/sso/providers?tenant=<slug>` | Providers shown on the sign-in page |
| `GET /api/v1/auth/sso/login/<provider-id>` | Starts a sign-in |
| `GET /api/v1/auth/sso/callback` | Redirect URL for the identity provider |
| `/api/v1/tenants/<tenant-id>/sso/providers` | Manage providers (tenant administrators) |
| `GET /api/v1/tenants/<tenant-id>/sso/logs` | Sign-in log (tenant administrators) |

## Try it locally with Keycloak

The development Compose file runs Keycloak on `http://localhost:8090` with the
`securestor` realm from `keycloak/imports/securestor-realm.json`. The file contains
the client `securestor-api`, its secret and test users. They are public: use this
realm only for local development.

Use `http://localhost:8090/realms/securestor` as the issuer URL. The Compose file
already maps it to the Keycloak container.

```bash
curl http://localhost:8090/realms/securestor/.well-known/openid-configuration
```

## Troubleshooting

| Symptom | Check |
|---|---|
| The provider refuses the redirect URL | `PUBLIC_URL` and the redirect URL registered with the provider must match exactly |
| Discovery fails | Issuer URL, and [step 3](#3-reaching-the-identity-provider) for internal providers |
| "auto-provisioning is disabled" in the log | Turn on automatic provisioning for the provider |
| "MFA required but not asserted by IdP" in the log | The provider must require MFA and report it in the ID token |
| Wrong role | Compare the `groups` claim in the ID token with the role mappings |
