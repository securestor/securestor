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

## Enforce single sign-on

**Enforce SSO** turns passwords off for the tenant while the provider is enabled:

- Sign-in on the web and in the registries (Docker, npm, Helm and so on) refuses the
  account password. API keys and CI tokens keep working, so give clients an API key.
- Password resets are not sent, and earlier reset links stop working.
- Open sessions last until they expire. To end them at once, sign the users out, see
  [ACCESS_CONTROL.md](ACCESS_CONTROL.md#sessions).
- **Platform administrators can still use their password.** This is the way in when the
  identity provider is down. Protect these accounts with two-step verification.

Before you turn it on:

1. Save the provider without it, sign in through the provider, and give that account the
   admin role (or map a group to it). SecureStor refuses to enforce SSO until an active
   administrator has done this, so that you do not lock yourself out.
2. **Move the users.** SecureStor does not link a password account to single sign-on, not
   even with the same e-mail address, and an address can be used only once in a tenant.
   Someone with a password account cannot sign in through the provider until an
   administrator changes the e-mail address of the old account. Then deactivate it. Deleting
   it is not enough, because a deleted account keeps its address. This does not help if the
   user name of the old account is the same e-mail address; user names cannot be changed.
   The new account starts without the roles, groups and API keys of the old one.

If nobody can sign in any more, someone with access to the server turns it off. `--username`
is the tenant's user who asked for it, for the audit record:

```bash
./main admin allow-passwords --tenant <slug> --username <user>
```

**Longest session** is how long a sign-in through the provider lasts. The tenant's own limit
and the platform's 24 hours apply too; the shortest one counts.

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
