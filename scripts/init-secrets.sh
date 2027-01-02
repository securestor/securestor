#!/usr/bin/env bash
# Creates protected bootstrap and local Compose credentials.
# Existing files are never overwritten. Passwords are not printed.
set -euo pipefail

cd "$(dirname "$0")/.."
umask 077
mkdir -p secrets
# The folder keeps other users of this computer out. The files in it are
# readable, because the server in the container is user 1000, whoever runs this.
chmod 700 secrets

for name in admin_password super_admin_password; do
  f="secrets/${name}.txt"
  if [ -s "$f" ]; then
    echo "keep   $f (already exists)"
  else
    # 24 chars from a policy-friendly alphabet plus guaranteed upper/lower/digit/symbol
    base=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 20)
    printf '%sAa1!' "$base" > "$f"
    echo "create $f"
  fi
  chmod 644 "$f"
done

# Master key of the ha profile (ENCRYPTION_MODE=local). Never replace it once
# there is data: what it encrypted could not be read any more.
kms_key="secrets/kms_master_key.txt"
if [ -s "$kms_key" ]; then
  echo "keep   $kms_key (already exists)"
else
  openssl rand -hex 32 > "$kms_key"
  echo "create $kms_key"
fi
chmod 644 "$kms_key"

compose_env=".env.compose"
if [ -s "$compose_env" ]; then
  echo "keep   $compose_env (already exists)"
else
  postgres_user="securestor_$(openssl rand -hex 4)"
  postgres_password=$(openssl rand -hex 32)
  replication_user="replicator_$(openssl rand -hex 4)"
  replication_password=$(openssl rand -hex 32)
  redis_password=$(openssl rand -hex 32)
  jwt_secret=$(openssl rand -hex 64)
  keycloak_admin="securestor_$(openssl rand -hex 4)"
  keycloak_admin_password=$(openssl rand -hex 32)
  keycloak_db_user="keycloak_$(openssl rand -hex 4)"
  keycloak_db_password=$(openssl rand -hex 32)

  cat > "$compose_env" <<EOF
POSTGRES_USER=$postgres_user
POSTGRES_PASSWORD=$postgres_password
POSTGRES_REPLICATION_USER=$replication_user
POSTGRES_REPLICATION_PASSWORD=$replication_password
DATABASE_URL=postgresql://$postgres_user:$postgres_password@postgres:5432/securestor?sslmode=disable
DATABASE_HA_URL=postgresql://$postgres_user:$postgres_password@postgres-primary:5432/securestor?sslmode=disable
DATABASE_REPLICA_URL=postgresql://$postgres_user:$postgres_password@postgres-standby:5432/securestor?sslmode=disable
REDIS_PASSWORD=$redis_password
REDIS_URL=redis://:$redis_password@redis:6379/0
REDIS_HA_URL=redis://:$redis_password@redis-master:6379/0
JWT_SECRET=$jwt_secret
KEYCLOAK_ADMIN=$keycloak_admin
KEYCLOAK_ADMIN_PASSWORD=$keycloak_admin_password
KEYCLOAK_DB_USER=$keycloak_db_user
KEYCLOAK_DB_PASSWORD=$keycloak_db_password
ENVIRONMENT=development
HA_ENVIRONMENT=development
HA_ENCRYPTION_MODE=local
EOF
  chmod 600 "$compose_env"
  echo "create $compose_env"
fi

# Your own settings go here; docker-compose.yml needs the file
if [ ! -e .env ]; then
  : > .env
  echo "create .env (empty)"
fi

echo
echo "Read the admin password:  cat secrets/admin_password.txt"
echo "The super admin password is only used if BOOTSTRAP_SUPER_ADMIN_USERNAME/EMAIL are set in .env."
