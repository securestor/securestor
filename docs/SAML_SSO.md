# SAML 2.0 single sign-on

SecureStor is a SAML 2.0 service provider (SP) for Okta, Microsoft Entra ID,
ADFS, Ping, OneLogin, Google Workspace, Keycloak and other IdPs. Logins start
in SecureStor (SP-initiated): the browser is redirected to the IdP with an
`AuthnRequest` (HTTP-Redirect binding) and the IdP posts the response back
(HTTP-POST binding).

## 1. Create the provider in SecureStor

Admin → SSO → Add provider → Protocol **SAML 2.0**, then fill in:

| Field | Where to find it in the IdP |
|---|---|
| IdP Entity ID (Issuer) | "Identity Provider Issuer" (Okta), "Microsoft Entra Identifier" (Entra), `http://<adfs>/adfs/services/trust` (ADFS) |
| IdP Single Sign-On URL | the HTTP-Redirect SSO URL |
| IdP Signing Certificate | the X.509 signing certificate, PEM or base64 |
| NameID format | optional; *persistent* or *email* |

Save it, then copy the two values shown on the form into the IdP:

- **Entity ID / Audience** (also the metadata URL):
  `<PUBLIC_URL>/api/v1/auth/sso/saml/<provider_id>`
- **ACS / Reply URL** (HTTP-POST):
  `<PUBLIC_URL>/api/v1/auth/sso/saml/<provider_id>/acs`

IdPs that import metadata can be given the entity ID URL directly.
`PUBLIC_URL` must be the URL users reach SecureStor on.

## 2. Attributes

| SecureStor field | Attributes recognized by default | Override (attribute mapping key) |
|---|---|---|
| email (required) | `email`, `mail`, `emailaddress`, the WS-Fed/Entra and LDAP OID names, or an email NameID | `email` |
| display name | `displayName`, `name`, `cn` | `name` |
| first / last name | `givenName`, `sn` / `surname` | `given_name`, `family_name` |
| groups (for role mapping) | `groups`, `memberOf`, `role`, the Entra group/role claims | `groups` |
| account identifier | the NameID | `subject` |

The account identifier must be stable: a **transient** NameID is refused unless
an attribute is mapped to `subject`.

### Roles

New accounts get the provider's default role. With role mappings, the identity
provider decides the role at every sign-in: a user who leaves a mapped group falls
back to the default role. Without role mappings, the default role is used only
once, and a role an administrator gives in SecureStor stays. This is the same
for OIDC.

### Enforce single sign-on

Works as with OpenID Connect, see
[Enforce single sign-on](OIDC_INTEGRATION.md#enforce-single-sign-on). Read it before you turn
it on: password accounts are not linked to single sign-on.

## Security behaviour

- The response or the assertion must be signed with the configured certificate
  (crewjam/saml + goxmldsig). Issuer, audience, recipient/destination and the
  validity window are checked.
- `InResponseTo` must match the request SecureStor sent, and the login state is
  single-use and bound to the browser with an HttpOnly cookie, so assertions
  cannot be replayed or injected into another user's browser. IdP-initiated
  logins are not accepted.
- The state cookie uses `SameSite=None; Secure` so it survives the IdP's
  cross-site POST. SAML login therefore needs HTTPS, except in local
  development where the IdP runs on the same host.
- "Require MFA" accepts a `MultiFactor` (or similar) authentication context or
  Entra's `multipleauthn` method reference. Allowed email domains apply as for OIDC.
- Not supported yet: encrypted assertions, signed AuthnRequests, single logout.
