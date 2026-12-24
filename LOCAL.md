# Local Compose bundle test

Tests the production bundle (`deploy/compose`) on this machine with locally
built images. Run the commands from the repository root unless a step says
otherwise. `sudo` is needed for Docker unless your user is in the `docker`
group (`sudo usermod -aG docker $USER`, then log in again).

## 1. Build the images

```bash
sudo docker build -t local/securestor-api:0.0.0-test . &&
sudo docker build -t local/securestor-frontend:0.0.0-test frontend
```

Check the sizes, and that the API runs as the unprivileged `securestor` user
with its scanners working:

```bash
sudo docker images 'local/securestor-*' &&
sudo docker run --rm local/securestor-api:0.0.0-test sh -c 'id && security-tools-health'
```

`id` should print `uid=1000(securestor)`. Build the API image with
`--build-arg INCLUDE_JAVA=false` to see the smaller variant without Java and
Maven.

## 2. Package and unpack the bundle

```bash
deploy/compose/package.sh 0.0.0-test local &&
mkdir -p ~/securestor-test &&
tar xzf dist/securestor-compose-0.0.0-test.tar.gz -C ~/securestor-test
```

## 3. Set up the bundle

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
./init.sh
```

Edit `.env` in that folder:

```dotenv
SECURESTOR_DOMAIN=localhost
SECURESTOR_TLS=internal
HTTP_PORT=8081
HTTPS_PORT=8443

# First admin: required, created on the first start
BOOTSTRAP_ADMIN_USERNAME=your.name
BOOTSTRAP_ADMIN_EMAIL=you@yourcompany.com
```

Ports 8081 and 8443 avoid clashes with the development stack.

## 4. Allow mock encryption for this test

Production mode refuses mock encryption, and AWS KMS is the only supported
KMS. Without AWS locally, create `compose.override.yaml` in the bundle folder.
The bundle does not include it; Docker Compose loads it automatically:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
cat > compose.override.yaml <<'EOF'
services:
  api:
    environment:
      ENVIRONMENT: development
      ENCRYPTION_MODE: mock
EOF
```

**Do not ship this file to a real site.**

Check that Compose picks it up and sees the admin settings. Expect
`ENVIRONMENT: development`, `ENCRYPTION_MODE: mock` and your admin username:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose config | grep -E "ENVIRONMENT|ENCRYPTION_MODE|BOOTSTRAP_ADMIN_USERNAME"
```

## 5. Start and check

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose up -d &&
sudo docker compose ps
```

The first start takes a few minutes while migrations run and scanners download
their databases. Wait until `api` shows `healthy`, then:

1. Open <https://localhost:8443> and accept the certificate warning, which is
   expected with Caddy's own CA.
   Use the HTTPS port directly: `https://localhost:8081` fails (that port is
   plain HTTP), and `http://localhost:8081` redirects to port 443, which is
   not mapped in this test.
2. Sign in as `BOOTSTRAP_ADMIN_USERNAME` with the password from
   `secrets/admin_password` in the bundle folder, then change it.

## 6. Optionally test backup and restore

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo ./backup.sh &&
ls backups
```

Restore (replaces the test's database and storage; asks to confirm):

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo ./restore.sh backups/<timestamp>
```

## Updating the test after repository changes

Rebuild the images that changed (step 1), then re-package and unpack over the
existing folder. The tarball does not contain `.env`, `secrets/`, `certs/`
or `compose.override.yaml`, so those are kept:

```bash
deploy/compose/package.sh 0.0.0-test local &&
tar xzf dist/securestor-compose-0.0.0-test.tar.gz -C ~/securestor-test &&
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose up -d
```

### Only the UI changed

For a change under `frontend/` only, skip re-packaging: the bundle runs
`local/securestor-frontend:0.0.0-test`, so rebuild that image under the same
tag and recreate only the `frontend` container. The API, database and proxy
keep running.

```bash
sudo docker build -t local/securestor-frontend:0.0.0-test frontend &&
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose up -d --no-deps frontend &&
sudo docker compose ps frontend
```

`ps` should show the container as just created. If it still shows the old
one, force it:

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose up -d --no-deps --force-recreate frontend
```

Then open <https://localhost:8443> and hard-refresh (Ctrl+Shift+R), or the
browser may keep the old JavaScript. If the change still does not show, check
that the build used your working tree and that the container runs the new
image:

```bash
sudo docker images local/securestor-frontend --format '{{.ID}} {{.CreatedSince}}' &&
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose images frontend &&
sudo docker compose logs --tail=40 frontend
```

Both image IDs should match and the image should be minutes old. Changes to
the API, `deploy/compose/` or migrations need the full update above.

## Testing invitations without an email server

Inviting a user sends an email. The bundle has no SMTP server, so the
invitation fails with "Email is not configured". For tests, run
[Mailpit](https://mailpit.axllent.org/): it accepts every message and shows it
in a web inbox. Write `compose.override.yaml` again with Mailpit added
(`BASE_URL` makes the links in emails point at port 8443):

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
cat > compose.override.yaml <<'EOF'
services:
  api:
    environment:
      ENVIRONMENT: development
      ENCRYPTION_MODE: mock
      SMTP_HOST: mailpit
      SMTP_PORT: "1025"
      SMTP_TLS: "false"
      BASE_URL: https://localhost:8443
  mailpit:
    image: axllent/mailpit:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8025:8025"
    networks: [edge]
EOF
```

Start Mailpit and restart the API with the new settings:

```bash
sudo docker compose up -d mailpit && sudo docker compose up -d --no-deps --force-recreate api
```

Then:

1. In **Access → Users**, tab **Invitations**, choose **Resend** next to the
   invitation. Invitations made after the restart are sent straight away.
2. Open the inbox at <http://localhost:8025> and open the invitation.
3. Open its link in a private browser window (you are signed in as the admin
   in the normal one), set the user's password and sign in.

To remove Mailpit, take the `SMTP_*`, `BASE_URL` and `mailpit` lines out of
`compose.override.yaml`, then:

```bash
sudo docker compose up -d --remove-orphans --force-recreate api
```

## Troubleshooting

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose ps -a &&
sudo docker compose logs --tail=80 api
```

Replace `api` with `proxy`, `opa`, `postgres` or `frontend` for the other
services.

| Symptom | Cause and fix |
|---|---|
| `api` is unhealthy within seconds; log says `BOOTSTRAP_ADMIN_USERNAME must be set explicitly when ENVIRONMENT=production` | The first admin is missing from `.env`, or the override is not loaded. Repeat steps 3 and 4. |
| `docker compose config` stops with `required variable … is missing a value` | That setting is empty in `.env`. Secrets come from `./init.sh`; the rest you set yourself. |
| `opa` log shows `rego_parse_error: unexpected package keyword` | Policies from before the OPA 1.x fix. Re-package (see above) or copy `policies/*.rego` into the bundle's `policies/`, then `sudo docker compose restart opa`. |
| Browser cannot connect | Use `https://localhost:8443`, and check that `SECURESTOR_DOMAIN=localhost` and `proxy` is running. |

## Cleanup

**This deletes the test's data volumes.**

```bash
cd ~/securestor-test/securestor-compose-0.0.0-test &&
sudo docker compose down -v
```
