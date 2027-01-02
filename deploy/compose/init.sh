#!/bin/sh
# One-time setup for the production bundle. Creates, without overwriting
# anything that exists:
#   .env                          from .env.example, with generated secrets
#   secrets/admin_password        first admin password (tenant "admin")
#   secrets/super_admin_password  platform super admin password
#   secrets/kms/master.key        master key for ENCRYPTION_MODE=local
#   certs/postgres/               CA certificate and server certificate for
#                                 PostgreSQL TLS (production requires it)
#   certs/postgres-ca/ca.key      the CA's key: only needed to renew; not mounted
#   certs/tls/                    place your own HTTPS certificate here if used
#
# Needs: openssl. Run from the bundle directory.
set -eu
cd "$(dirname "$0")"
umask 077

command -v openssl >/dev/null || { echo "init.sh: openssl is required" >&2; exit 1; }

rand_hex() { openssl rand -hex "$1"; }

# --- .env -------------------------------------------------------------------
if [ ! -f .env ]; then
	# PostgreSQL keeps the password it was created with: new secrets do not
	# reach a database volume that already exists. Best effort: this needs
	# access to Docker without sudo.
	pgvol="${COMPOSE_PROJECT_NAME:-securestor}_pgdata"
	if docker volume inspect "$pgvol" >/dev/null 2>&1; then
		echo "init.sh: the database volume $pgvol already exists, but there is no .env." >&2
		echo "A new .env would get a new POSTGRES_PASSWORD that this database does not accept," >&2
		echo "and the API would fail with \"password authentication failed\"." >&2
		echo "  - To keep the data: restore .env (and secrets/, certs/) from your backup." >&2
		echo "  - To start empty: docker compose down -v (deletes ALL SecureStor data), then run ./init.sh again." >&2
		exit 1
	fi
	cp .env.example .env
	set_var() { # set_var NAME VALUE, only when NAME= is still empty
		sed -i.bak "s|^$1=\$|$1=$2|" .env && rm -f .env.bak
	}
	set_var POSTGRES_PASSWORD "$(rand_hex 24)"
	set_var APP_DB_PASSWORD "$(rand_hex 24)"
	set_var REDIS_PASSWORD "$(rand_hex 24)"
	set_var JWT_SECRET "$(rand_hex 48)"
	# The SMTP credential cipher uses the first 32 characters of this value.
	set_var SMTP_ENCRYPTION_KEY "$(rand_hex 16)"
	set_var SECURESTOR_MASTER_KEY "$(rand_hex 32)"
	set_var SCAN_WORKER_TOKEN "$(rand_hex 32)"
	# Audit checkpoint signing key (Ed25519 seed). Production refuses a key on
	# the storage volume, so it lives here with the other secrets.
	set_var AUDIT_CHAIN_SIGNING_KEY "$(openssl rand -base64 32)"
	# Scanners run in a sandboxed container of their own if this computer can do
	# it: the sandbox needs Landlock (Linux 5.13 or later)
	if grep -qw landlock /sys/kernel/security/lsm 2>/dev/null; then
		sed -i.bak -e 's/^SCAN_EXECUTION=embedded$/SCAN_EXECUTION=worker/' -e 's/^# COMPOSE_PROFILES=scan-workers$/COMPOSE_PROFILES=scan-workers/' .env && rm -f .env.bak
		echo "Scanners will run in separate, sandboxed scan workers (see README.md)."
	else
		echo "Landlock was not found here, so scanners will run in the API container, next to its keys." >&2
		echo "If the server has Linux 5.13 or later with Landlock, turn on scan workers in .env (see README.md)." >&2
	fi
	echo "Created .env with generated secrets. Now edit the domain, TLS, KMS and image settings."
else
	echo ".env exists; not changed."
	# Not switched on here: workers need more memory and disk
	if ! grep -q '^SCAN_EXECUTION=worker' .env && grep -qw landlock /sys/kernel/security/lsm 2>/dev/null; then
		cat <<'MSG'
Scanners run in the API container, next to its keys and database. This server can
run them in a sandboxed container of their own instead (about 8 GB of memory and
15 GB of disk). Recommended: set these in .env, then run docker compose up -d:
  SCAN_EXECUTION=worker
  COMPOSE_PROFILES=scan-workers
MSG
	fi
fi
chmod 600 .env

# Installs from before the separate application database user get one now
if ! grep -q '^APP_DB_PASSWORD=.' .env; then
	sed -i.bak '/^APP_DB_PASSWORD=$/d' .env && rm -f .env.bak
	printf 'APP_DB_PASSWORD=%s\n' "$(rand_hex 24)" >> .env
	echo "Added APP_DB_PASSWORD: the API now connects as the least-privilege user securestor_runtime."
fi

# Installs from before separate scan workers get a token for them. It is unused
# until SCAN_EXECUTION=worker.
if ! grep -q '^SCAN_WORKER_TOKEN=.' .env; then
	sed -i.bak '/^SCAN_WORKER_TOKEN=$/d' .env && rm -f .env.bak
	printf 'SCAN_WORKER_TOKEN=%s\n' "$(rand_hex 32)" >> .env
	echo "Added SCAN_WORKER_TOKEN, for separate scan workers (optional, see README.md)."
fi

# Installs from before the injected audit key kept it on the storage volume,
# which production now refuses. Keep that key rather than make a new one, so
# existing checkpoints still verify.
if ! grep -q '^AUDIT_CHAIN_SIGNING_KEY=.' .env; then
	cat >&2 <<'MSG'
init.sh: AUDIT_CHAIN_SIGNING_KEY is empty in .env, and the API refuses to start
in production without it. To keep the key from your storage volume:
  docker compose run --rm --no-deps --entrypoint cat api /app/storage/keys/audit-chain-ed25519.key
and put the output in .env as AUDIT_CHAIN_SIGNING_KEY=<value>. On a new install,
or if that file does not exist: AUDIT_CHAIN_SIGNING_KEY=$(openssl rand -base64 32)
(see docs/AUDIT_LOG_INTEGRITY.md for rotating to a new key).
MSG
fi

# --- bootstrap passwords ------------------------------------------------------
mkdir -p secrets
for f in admin_password super_admin_password; do
	if [ ! -s "secrets/$f" ]; then
		# Letters, digits and symbols, to satisfy the password policy
		printf '%s!Aa1' "$(rand_hex 16)" > "secrets/$f"
		echo "Created secrets/$f"
	fi
done
# The API runs as an unprivileged user (uid 1000) and reads these through a
# bind mount, so the files are world-readable; the secrets/ directory itself
# stays private (0700), which keeps other host users out.
chmod 700 secrets
chmod 644 secrets/admin_password secrets/super_admin_password
# Keys for air-gapped bundles go here (see BUNDLE_* in .env.example).
mkdir -p secrets/bundle
chmod 755 secrets/bundle
# Master key for ENCRYPTION_MODE=local. Never regenerate it once data exists:
# content encrypted under it would become unreadable. Back it up separately.
mkdir -p secrets/kms
if [ ! -s secrets/kms/master.key ]; then
	rand_hex 32 > secrets/kms/master.key
	echo "Created secrets/kms/master.key: back it up separately from your data backups"
fi
chmod 755 secrets/kms
chmod 644 secrets/kms/master.key

# --- PostgreSQL TLS -----------------------------------------------------------
# The API connects with sslmode=verify-full to the host name "postgres".
mkdir -p certs/postgres certs/postgres-ca certs/tls
if [ ! -f certs/postgres/server.crt ]; then
	(
		cd certs/postgres
		openssl req -x509 -new -nodes -newkey rsa:3072 -days 3650 \
			-keyout ../postgres-ca/ca.key -out ca.crt -subj "/CN=SecureStor PostgreSQL CA" 2>/dev/null
		openssl req -new -nodes -newkey rsa:3072 \
			-keyout server.key -out server.csr -subj "/CN=postgres" 2>/dev/null
		printf 'subjectAltName=DNS:postgres\nextendedKeyUsage=serverAuth\n' > server.ext
		openssl x509 -req -in server.csr -CA ca.crt -CAkey ../postgres-ca/ca.key -CAcreateserial \
			-days 825 -out server.crt -extfile server.ext 2>/dev/null
		rm -f server.csr server.ext ca.srl
		chmod 600 ../postgres-ca/ca.key server.key
		chmod 644 ca.crt server.crt
	)
	echo "Created PostgreSQL TLS certificates in certs/postgres (server certificate valid 825 days)."
fi

cat <<'EOF'

Next:
  1. Edit .env: SECURESTOR_DOMAIN, SECURESTOR_TLS, SECURESTOR_REGISTRY/VERSION,
     BOOTSTRAP_ADMIN_USERNAME/EMAIL (the first admin) and AWS KMS.
  2. docker compose config --quiet     # checks the settings
  3. docker compose up -d
  4. Sign in as BOOTSTRAP_ADMIN_USERNAME with the password in secrets/admin_password,
     then change it.
  5. Back up .env, secrets/ and certs/ now (./backup.sh does this with the data).
EOF
