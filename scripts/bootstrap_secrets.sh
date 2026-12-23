#!/usr/bin/env sh
# Generates this installation's own secrets: ./secrets/* and .env.
# Existing files are kept, so it is safe to run again.
set -eu

cd "$(dirname "$0")/.."

SECRETS_DIR="${1:-./secrets}"
mkdir -p "$SECRETS_DIR"
umask 077

write_secret() {
  file="$1"
  generator="$2"
  if [ ! -f "$SECRETS_DIR/$file" ]; then
    sh -c "$generator" > "$SECRETS_DIR/$file"
    chmod 600 "$SECRETS_DIR/$file"
    echo "Created $SECRETS_DIR/$file"
  else
    echo "Exists  $SECRETS_DIR/$file (skipped)"
  fi
}

# Hex, because some of these end up in connection URLs
write_secret "postgres_password" "openssl rand -hex 32"
write_secret "postgres_replication_password" "openssl rand -hex 32"
write_secret "redis_password" "openssl rand -hex 32"
write_secret "jwt_secret" "openssl rand -hex 64"
write_secret "keycloak_db_password" "openssl rand -hex 32"

if [ ! -f .env ]; then
  sed -e "s|^JWT_SECRET=.*|JWT_SECRET=$(cat "$SECRETS_DIR/jwt_secret")|" \
      -e "s|^ENCRYPTION_KEY=.*|ENCRYPTION_KEY=$(openssl rand -hex 32)|" \
      -e "s|^KEYCLOAK_ADMIN_PASSWORD=.*|KEYCLOAK_ADMIN_PASSWORD=$(openssl rand -hex 16)|" \
      -e "s|^KEYCLOAK_DB_PASSWORD=.*|KEYCLOAK_DB_PASSWORD=$(cat "$SECRETS_DIR/keycloak_db_password")|" \
      .env.example > .env
  chmod 600 .env
  echo "Created .env"
else
  echo "Exists  .env (skipped)"
fi

echo
echo "Secret bootstrap completed. Keep a backup of .env and $SECRETS_DIR."
echo "For the ha profile, also run scripts/generate_dev_certs.sh or add your own certificates."
