# Using API keys

API keys let scripts, build systems and registry clients (Docker, npm, pip, Maven,
Helm) use SecureStor without a password.

## Create a key

1. Sign in and open your profile from the user menu at the top right.
2. Open the **API Keys** tab and choose **Create API Key**.
3. Enter a name, select the scopes, and optionally set an expiry date and rate limits.
   Scopes that your role does not allow are greyed out.
4. Copy the key. **It is shown only once.** If you lose it, revoke it and create a new
   one.

A key has the form `<key_id>:<secret>`. Use the whole value, including the colon.

## Use it

```bash
export API_KEY='<key_id>:<secret>'

curl -H "Authorization: Bearer $API_KEY" https://artifacts.example.com/api/v1/repositories
curl -H "Authorization: Bearer $API_KEY" https://artifacts.example.com/api/v1/artifacts
```

`scripts/test_api_key.sh` tries a key against a server. It reads `API_KEY` from the
environment:

```bash
./scripts/test_api_key.sh -u https://artifacts.example.com -t artifacts
```

- Registry clients: [NATIVE_REGISTRIES.md](NATIVE_REGISTRIES.md)
- Build systems: [CI_CD_INTEGRATION.md](CI_CD_INTEGRATION.md)
- All endpoints: [API_REFERENCE.md](API_REFERENCE.md)

## Manage keys

| Request | Purpose |
|---|---|
| `GET /api/v1/keys` | Your keys. Tenant administrators see every key of the tenant, and can add `?user_id=<id>`. |
| `POST /api/v1/keys` | Create a key |
| `DELETE /api/v1/keys/<key_id>` | Revoke a key |
| `GET /api/v1/scopes` | Scopes, and which of them your role allows |

A key also stops working when its owner's account is deactivated.

## Good practice

- Give each key only the scopes it needs, and use a separate key for each system.
- Set an expiry date.
- Keep keys in a secret store, never in version control or logs.
- Revoke keys that are unused or may have leaked.

## Troubleshooting

| Response | Likely cause |
|---|---|
| `401` | The key is incomplete, expired or revoked, or its owner's account is deactivated |
| `403` | The key lacks a scope, or its owner's role does not allow the action |
| `429` | A rate limit was reached; wait for the time in `Retry-After` |
