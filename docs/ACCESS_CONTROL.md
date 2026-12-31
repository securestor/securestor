# Access control

Every request under `/api/v1` and every native registry request (`/v2/`, `/npm/`, `/pypi/`) is checked against the caller's **current** account, not only their token.

- **Disabled or deleted users lose access within about 10 seconds.** Their sessions and API keys stop working.
- **Demoted users lose their old rights the same way.** Access no longer waits for the 24-hour token to expire.

The check is in [`internal/middleware/access_guard.go`](../internal/middleware/access_guard.go). It is **deny by default**: a change that is not listed there needs a tenant administrator, so a new endpoint is safe until someone decides who may use it.

## Roles

| Role | Can read | Can change |
|---|---|---|
| `viewer` | Everything in the tenant except the audit trail and installation settings | Their own API keys (read scopes only) |
| `auditor` | As viewer, plus the audit trail | Their own API keys (read scopes only) |
| `developer` | As viewer | Uploads, pushes and publishes; artifacts, properties, scans, signatures, Helm charts |
| `security_admin` | As auditor | As developer, plus policies, signing keys and CRA/compliance reports |
| `artifact_admin` | As viewer | As developer, plus creating and deleting repositories |
| `admin` | Everything in the tenant | Everything in the tenant: users, roles, SSO, settings, retention, legal holds |
| Platform admin (`is_super_admin`) | Everything | Everything, including the license, tenants, encryption key administration and the shared proxy cache |

Users are always confined to their own tenant. Looking up a user, role, repository or scan of another tenant answers *not found*. Only platform admins can cross tenants, and those accesses are logged.

## API keys

- A key can never do more than its owner.
  - Read-only roles can only create keys with `read` or `…:read` scopes.
  - Only admins can create `admin` or `*` keys.
- An administrator's key without an `admin`, `admin:all` or `*` scope does not act as an administrator. It cannot override or approve promotions as one, control device updates, change sign-in or act across tenants.
- CI tokens never act as an administrator.
- A key stops working when its owner is deactivated.
- Registry pushes need both a write scope on the key and a role that may write.

## Things that are always protected

- **Users:** the user update endpoint changes only `first_name`, `last_name`, `display_name`, `email` and `is_active`. Password hashes are never returned by the API.
- **Built-in roles:** they are shared by every tenant, so tenant admins cannot change them.
- **Legal holds:** content under an active hold cannot be deleted. This covers artifacts, Helm charts and whole repositories; the API answers *409*.

## Sessions

- Signing out (`POST /api/auth/logout`) revokes the token on the server; a
  copied token stops working within seconds on every API replica.
- `POST /api/auth/logout-all` signs the user out on every device. Admins can
  do the same for a user with `POST /api/v1/users/<id>/sessions/revoke`.
- Changing or resetting a password, deactivating a user and deleting a user
  end all of that user's sessions. After a password change the current
  session continues with a new token.
- Tokens issued before this version have no session ID and must sign in again.
- If the session store cannot be reached, requests are refused (fail closed).

## Repository access and groups

A repository with no grants is open to everyone in the tenant, as their role
allows. Once it has grants (the repository's **Access** tab), only tenant
admins and the people and groups granted see it; everyone else gets
*not found*. A grant is `read`, `write` or `manage`, and never gives more than
the person's role. The same check runs for the web API and the native
registries. Group membership is not cached: adding someone to a group, or
removing them, takes effect on their next request.

Groups come from three places, shown as a badge in **Users > Groups**:

| Source | Created by | Members changed by |
|---|---|---|
| `scim` | Your identity provider, over SCIM | Only the identity provider |
| `sso` | The groups claim at SSO sign-in | The person's next sign-in |
| `local` | A tenant admin in SecureStor | Tenant admins, if the group settings allow local groups |

**Group settings** (`GET`/`PUT /api/v1/groups/settings`, admins only for `PUT`):

- **Local groups.**
  - `auto` (the default): local groups are allowed until a SCIM token is
    active. From then on the identity provider is the only source of groups.
  - `deny`: never allowed.
  - `allow`: identity-provider groups and local groups side by side.
  - Existing local groups can always be deleted.
- **Sync groups at SSO sign-in.** For SSO without SCIM. Off by default.
  - Each sign-in sets the person's `sso` groups to exactly the token's groups
    claim. Someone removed from a group in the identity provider loses its
    access at their next sign-in.
  - Groups are matched by the claim value. Entra ID sends group object IDs,
    so rename the group to something readable; the claim still matches.
  - The sync is paused while a SCIM token is active, because SCIM is
    authoritative.
  - If the token leaves groups out, nothing is removed. Entra ID does this
    above 200 groups: assign only the relevant groups to the application. A
    claim of more than 500 groups is also not used to remove anyone.
  - A sync failure is logged and never blocks the sign-in.
  - OIDC reads the `groups` claim, not `roles`. SAML reads the attribute
    mapped to `groups`, or a standard groups attribute.

**When the identity provider takes over a local group.** Moving from local
groups to SCIM or sign-in sync keeps repository access working:

- A SCIM group created with the same name as a local group (ignoring case)
  takes that group over. So does a SCIM update of a local group. A groups
  claim naming a local group does the same.
- The group keeps its ID and its repository grants.
- SCIM replaces the members at once with the identity provider's.
- Sign-in sync changes each existing member when that person next signs in
  with SSO. Remove anyone who never signs in with SSO yourself, before the
  takeover.
- A SCIM takeover is recorded in the audit trail as `taken_over_from`.
- A groups claim that names a SCIM group is left alone.

## Invitations

- Invitations are always created in the caller's own tenant, by the caller;
  `tenant_id` and `invited_by` in the request body are ignored. Every invited
  role must exist in that tenant.
- Listing, resending and cancelling invitations, their email logs and the
  invitation statistics only ever see the caller's tenant (others answer
  *not found*). They need a tenant admin.
- Invitation links are never returned by the API. Only their SHA-256 is
  stored; a resend issues a new link and the old one stops working.
- Invitees accept with `POST /api/auth/invites/accept`; cancelled or expired
  invitations are refused.

## Package clients

Docker, npm, pip, Maven, NuGet, Go, Cargo, APT, RPM, Conan, Hugging Face, Terraform and OpenTofu clients follow the same rules as the API:
the account must be active, and reads need `artifacts:read`. Pushes need a publishing role and, for
API keys, `artifacts:write`. When a platform administrator suspends a tenant, its clients are
refused with `403` within seconds, whatever credential they use; those of a tenant that is scheduled
for deletion can still download, but not publish. Platform administrators are not blocked.

## Helm CLI

The Helm repository is also served at `/helm/<repo>/` for the Helm CLI and the
push plugin, which sign in with HTTP Basic credentials:

```
helm repo add myrepo https://securestor.example.com/helm/<repo> \
  --username <user> --password <api-key>
```

The password may be an API key (recommended), a session token, or the
account password (with sign-in lockout, and not if the tenant enforces single sign-on). The same rules as the API apply:
reads need `artifacts:read`; pushes and deletes need a publishing role and,
for API keys, `artifacts:write`; suspended tenants are refused; tenants
pending deletion and expired licenses are read-only. The UI keeps using
`/api/v1/helm/`.
