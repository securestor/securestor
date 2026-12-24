#!/bin/sh
# Restores a backup made by backup.sh, on this host or a new one.
#
#   ./restore.sh backups/20261216T120000Z
#
# On a new host: unpack the bundle (same or newer SecureStor version), copy the
# backup directory into it, and run this script. It restores .env, secrets/
# and certs/ from the backup when they are missing here.
#
# The database and storage of the current installation are REPLACED.
set -eu
cd "$(dirname "$0")"
umask 077

src=${1:?usage: ./restore.sh backups/<timestamp>}
[ -f "$src/database.dump" ] && [ -f "$src/storage.tar.gz" ] && [ -f "$src/config.tar.gz" ] ||
	{ echo "restore.sh: $src is not a backup.sh backup" >&2; exit 1; }

echo "Checking backup integrity…"
(cd "$src" && sha256sum -c SHA256SUMS)

if [ ! -f .env ]; then
	echo "Restoring .env, secrets/ and certs/ from the backup…"
	tar xzf "$src/config.tar.gz"
else
	echo "Keeping the existing .env, secrets/ and certs/ (delete them first to use the backup's)."
fi

printf 'This replaces the database and stored artifacts of this installation. Type "restore" to continue: '
read -r answer
[ "$answer" = "restore" ] || { echo "Aborted."; exit 1; }

compose() { docker compose "$@"; }

echo "Stopping SecureStor…"
compose stop proxy frontend api >/dev/null 2>&1 || true

echo "Starting the database…"
compose up -d --wait postgres redis

echo "Restoring database…"
# Recreate an empty database, then load the dump. Audit chain triggers are
# created after the data is loaded (pg_dump's post-data section), so the
# restored hash chain is kept as it was. Roles and grants are not part of the
# dump: the api recreates them on start.
compose exec -T postgres psql -U securestor -d postgres -v ON_ERROR_STOP=1 -q \
	-c "DROP DATABASE IF EXISTS securestor WITH (FORCE)" \
	-c "CREATE DATABASE securestor OWNER securestor"
compose exec -T postgres pg_restore -U securestor -d securestor --no-owner --no-privileges --exit-on-error < "$src/database.dump"

echo "Restoring storage volume…"
compose run --rm --no-deps -T --entrypoint sh api -c \
	'find /app/storage -mindepth 1 -delete && tar xzf - -C /app/storage' < "$src/storage.tar.gz"

echo "Starting SecureStor…"
compose up -d

cat <<'EOF'

Restored. Check:
  - docker compose ps            (all services healthy)
  - sign in and open a few artifacts (needs the same AWS KMS key)
  - GET /api/v1/audit/integrity  (audit log still verifies)
EOF
