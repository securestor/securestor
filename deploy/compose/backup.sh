#!/bin/sh
# Backs up a running SecureStor deployment into backups/<UTC timestamp>/:
#
#   database.dump    PostgreSQL (pg_dump custom format)
#   storage.tar.gz   artifact storage volume, including the audit checkpoint
#                    signing key unless AUDIT_CHAIN_SIGNING_KEY is set in .env
#   config.tar.gz    .env, secrets/ and certs/ (contains secrets)
#   SHA256SUMS
#
#   ./backup.sh            online backup (the service keeps running)
#   ./backup.sh --stop     stops the api during the backup, for an exact match
#                          between the database and the stored files
#
# The database is dumped before the files, so every artifact the dump refers
# to is in the storage archive (files written meanwhile are extra, not lost).
#
# Not included: your KMS keys, on purpose. With ENCRYPTION_MODE=local the master
# key is secrets/kms/master.key; with aws it is the AWS KMS key. Keep the key's
# own backup somewhere else: a backup that contains the key protects nothing,
# and without the key the encrypted artifacts cannot be read after a restore.
set -eu
cd "$(dirname "$0")"
umask 077

stop=false
[ "${1:-}" = "--stop" ] && stop=true

ts=$(date -u +%Y%m%dT%H%M%SZ)
dest="backups/$ts"
mkdir -p "$dest"

compose() { docker compose "$@"; }

restart_api() { if $stop; then compose start api >/dev/null; fi; }
if $stop; then
	echo "Stopping api…"
	compose stop api >/dev/null
	trap restart_api EXIT
fi

echo "Dumping database…"
compose exec -T postgres pg_dump -U securestor -d securestor -Fc > "$dest/database.dump"

echo "Archiving storage volume…"
# The api image has tar; --no-deps keeps the running stack untouched.
compose run --rm --no-deps -T --entrypoint tar api czf - -C /app/storage . > "$dest/storage.tar.gz"

echo "Archiving configuration…"
tar czf "$dest/config.tar.gz" --exclude=secrets/kms .env secrets certs

(cd "$dest" && sha256sum database.dump storage.tar.gz config.tar.gz > SHA256SUMS)

restart_api
trap - EXIT

echo
echo "Backup written to $dest:"
ls -lh "$dest"
echo
echo "config.tar.gz holds the installation's secrets except the encryption master key: store the backup encrypted and off this host."
if [ -f secrets/kms/master.key ]; then
	echo "secrets/kms/master.key is NOT in this backup: keep its own copy separately (needed to restore)."
fi
