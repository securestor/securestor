# Email and notifications

SecureStor sends email for invitations, password resets, account security
notices and (optionally) security alerts.

## Mail server

Set a global SMTP server (used by every tenant without its own):

```
SMTP_HOST=smtp.example.com
SMTP_PORT=587              # 465 = implicit TLS; 587/25 = STARTTLS
SMTP_USERNAME=securestor
SMTP_PASSWORD=…
FROM_EMAIL=securestor@example.com
FROM_NAME=SecureStor
BASE_URL=https://securestor.example.com   # links in emails; defaults to PUBLIC_URL
EMAIL_PRODUCT_NAME=SecureStor             # name shown in subjects and bodies
```

A tenant administrator can instead configure the tenant's own SMTP server
under **Settings > Email** (`/api/v1/smtp/*`, with connection and test-email
checks). Tenant passwords are stored encrypted with `SMTP_ENCRYPTION_KEY`.

Without any SMTP server nothing is sent and the start-up log says so.
Messages are never printed to the log, because they contain sign-in links.
For local testing, point `SMTP_HOST` at a mail catcher such as Mailpit
(`SMTP_HOST=mailpit SMTP_PORT=1025`).

`GET /api/v1/email/status` (admins) reports whether the global server is set.

## What is sent

| Message | When | How |
|---|---|---|
| Invitation | An admin invites a user | Directly, 3 attempts. The link works for 7 days. **Resend** issues a new link; older links stop working. |
| Password reset | A user asks on the sign-in page (*Forgot your password?*) | Directly. Single-use link valid for 30 minutes. |
| Password changed | Password changed or reset | Outbox |
| Signed out everywhere | The user or an admin revoked all sessions | Outbox |
| Account deactivated | An admin deactivated the account | Outbox |
| Access changed | A role was added or removed | Outbox |
| API key created | A key was created for the account | Outbox |
| Invitation accepted | Sent to the inviter | Outbox |
| Security alerts | Vulnerabilities found, download blocked, audit log integrity failure | Outbox, to `ALERT_EMAIL_TO` |
| Message to customers | A security administrator sends one | To the [contacts of a product](CRA_PRODUCTS_AND_TECHNICAL_FILE.md#send-it-from-securestor), only through the tenant's own mail server. Not in the outbox: the result is shown at the message |

Security notices cannot be switched off by the recipient. Customers can unsubscribe.

### Security of the links

- Invitation and reset tokens are 256-bit random values. The database stores
  only their SHA-256, so a database leak does not reveal usable links. Links
  to invitations created before this change were hashed by a migration and
  keep working.
- Tokens are sent to the API in request bodies (`POST /api/auth/invites/accept`,
  `POST /api/auth/password/reset`), not in API URLs, so they stay out of
  access logs. The reset page removes the token from the address bar.
- A reset request gives the same answer whether or not the account exists.
  Requests are limited to 3 per account and 10 per client address per hour.
  A completed reset signs the user out of every session and clears any
  sign-in lockout.
- Accounts without a local password (SSO only) cannot be reset this way.

## Outbox

Notices and alerts are written to the `email_outbox` table and delivered by a
background worker every 10 seconds. A slow or unavailable mail server never
delays a request, and a restart loses nothing. Failed deliveries are retried
after 30 s, 1 min, 2 min … up to 1 hour between tries. After 8 attempts a
message is marked `dead`. Several API replicas can run together: each message
is claimed by one of them (`FOR UPDATE SKIP LOCKED`). Delivered and dead
messages are removed after 30 days.

Administrators can see their tenant's deliveries (recipient, subject, status,
last error; never the body) and requeue dead ones:

```
GET  /api/v1/email/deliveries?status=dead
POST /api/v1/email/deliveries/<id>/retry
```

Messages with a secret link (invitations, resets) do not go through the
outbox, so the database never holds a usable link.

## Alerts by email

```
ALERT_EMAIL_TO=secops@example.com,oncall@example.com
ALERT_MIN_SEVERITY=critical      # or high
```

Alerts go through the global SMTP server, alongside any Slack or webhook
destinations (`ALERT_SLACK_WEBHOOK_URL`, `ALERT_WEBHOOK_URL`).

## In-app notifications

The bell in the header shows each user's unread count and newest notifications. *All notifications* opens the inbox, where users can:

- filter by category or show only unread ones;
- page back through older notifications;
- open the artifact or page a notification is about;
- mark notifications read, or delete them.

*Settings* (also under *Profile → Notifications*) chooses, per category:

- whether it shows in the app;
- whether it is also e-mailed;
- the lowest severity worth hearing about.

| Category | Sent when | To |
|---|---|---|
| `vulnerabilities` | A scan finds critical or high findings (again only when the counts change) | admins, security admins, artifact admins, developers |
| `exploited` | An artifact contains a CVE from the CISA or EU list of exploited vulnerabilities (CRA Art. 14) | admins, security admins, auditors |
| `signatures` | A signature does not verify or cannot be checked, or is missing where required | admins, security admins, artifact admins, developers |
| `downloads` | The download gate refuses an artifact (once per artifact and reason) | admins, security admins, artifact admins, developers |
| `support` | The support of a released product version ends in 90, 30 or 7 days, or today | admins, security admins |
| `audit` | A tenant's audit log fails its integrity check | admins, security admins, auditors |
| `account` | The user's own password, two-step verification, sessions, roles or API keys change | that user only; cannot be turned off in the app |

Defaults:

- Every category shows in the app.
- `vulnerabilities` starts at severity *high*.
- E-mail is opt-in, because the urgent cases are already e-mailed to the people responsible (the KEV and account e-mails above).

E-mail goes through the outbox. It is sent only for notifications shown in the app, and only the first time a user receives a given event.

**How it works and scales:**
- Publishing never blocks the request or scan that caused it. Events go to a bounded queue on each API replica (4096 events), and a background worker drains it. If the queue overflows, events are dropped and logged, not stalled.
- The worker writes one row per recipient in a single `INSERT … SELECT unnest(…)`. A per-user dedupe key on `(user_id, dedupe_key)` stops repeats, for example the same CVE in the same artifact.
- Reading an inbox, the unread count and marking read are single-index operations on `user_id`, whatever the tenant's size.
- Paging uses a keyset cursor (`created_at`, `notification_id`).
- The unread count stops at 1000; the badge shows *99+*.
- After a delivery, the tenant's browsers receive a content-free `notification`/`changed` message over `/ws/updates` and fetch their own count. Without a socket they poll every minute while the page is visible.
- Notifications are deleted after 90 days by the singleton job `notification-retention`.
- Tables: `notifications` and `notification_preferences` (migration `0007`), both tenant-isolated by row-level security.

**Access:** every user can manage only their own inbox. The store filters every read and write by tenant and user, so another person's notification IDs change nothing.

```
GET    /api/v1/notifications?limit=25&cursor=&category=&unread=true
GET    /api/v1/notifications/unread-count          {"count": 3, "capped": false}
POST   /api/v1/notifications/read                  {"ids": ["…"]}  or  {"all": true}
DELETE /api/v1/notifications/<id>
GET    /api/v1/notifications/preferences
PUT    /api/v1/notifications/preferences           {"preferences": {"downloads": {"in_app": false, "email": false, "min_severity": "info"}}}
```

`POST /read` with neither `ids` nor `all: true` is refused, so a client bug cannot clear an inbox.

