#!/usr/bin/env bash
# Light development setup: runs the server from your source code, with only
# PostgreSQL and Redis in containers and no scanners. See CONTRIBUTING.md.
#
#   scripts/light.sh        starts the server on http://localhost:8080
#   scripts/light.sh web    starts the web interface on http://localhost:3000
#   scripts/light.sh stop   stops PostgreSQL and Redis, keeps the data
#   scripts/light.sh reset  deletes the data of this setup
#
# If Docker needs sudo:      DOCKER="sudo docker" scripts/light.sh
# Another port:              PORT=8081 scripts/light.sh   (and the same for "web")
# Your own database server:  set DATABASE_MIGRATION_URL (its owner), DATABASE_URL
#                            (a user the server creates) and REDIS_URL
set -euo pipefail
cd "$(dirname "$0")/.."

dir="$PWD/.light"
export PORT="${PORT:-8080}"
read -ra docker <<< "${DOCKER:-docker}"
compose=("${docker[@]}" compose -f docker-compose.light.yml)

need() {
  command -v "$1" > /dev/null || { echo "$1 is not installed: $2" >&2; exit 1; }
}

start() {
  need go "https://go.dev/doc/install"
  need openssl "it creates the passwords"
  umask 077
  mkdir -p "$dir/storage"

  if [ -z "${DATABASE_MIGRATION_URL:-}" ]; then
    need "${docker[0]}" "https://docs.docker.com/get-docker/"
    if ! "${compose[@]}" up -d --wait; then
      echo 'PostgreSQL and Redis did not start. If Docker needs sudo: DOCKER="sudo docker" scripts/light.sh' >&2
      exit 1
    fi
    # As in production: the owner changes the schema, and the server works as a
    # user that row-level security applies to
    export DATABASE_MIGRATION_URL="postgresql://securestor_owner:light-development-only@127.0.0.1:15432/securestor?sslmode=disable"
    export DATABASE_URL="postgresql://securestor_runtime:light-development-only@127.0.0.1:15432/securestor?sslmode=disable"
    export REDIS_URL="redis://127.0.0.1:16379/0"
  fi

  # Other computers may reach the server, so its secrets are not fixed
  [ -s "$dir/jwt_secret" ] || openssl rand -hex 64 > "$dir/jwt_secret"
  [ -s "$dir/master.key" ] || openssl rand -hex 32 > "$dir/master.key"
  [ -s "$dir/admin_password" ] || printf '%sAa1!' "$(openssl rand -hex 10)" > "$dir/admin_password"

  export ENVIRONMENT=development
  JWT_SECRET="$(cat "$dir/jwt_secret")"
  export JWT_SECRET
  export BOOTSTRAP_ADMIN_USERNAME=admin
  export BOOTSTRAP_ADMIN_EMAIL=admin@example.com
  export BOOTSTRAP_ADMIN_PASSWORD_FILE="$dir/admin_password"
  export STORAGE_PATH="$dir/storage"
  # Keeps uploaded files readable after a restart, unlike the mode "mock"
  export ENCRYPTION_MODE=local
  export LOCAL_KMS_KEY_FILE="$dir/master.key"
  SECURESTOR_MASTER_KEY="$(cat "$dir/master.key")"
  export SECURESTOR_MASTER_KEY
  # Off, to start fast and without large downloads. Set them to true to work on them
  export OPA_ENABLED="${OPA_ENABLED:-false}"
  export VULNDB_ENABLED="${VULNDB_ENABLED:-false}"
  export MONITORING_ENABLED="${MONITORING_ENABLED:-false}"
  export DEPSCAN_DB="${DEPSCAN_DB:-off}"
  # Without scanners every scan fails, which blocks downloads. Findings still do
  export DOWNLOAD_GATE_BLOCK_FAILED="${DOWNLOAD_GATE_BLOCK_FAILED:-false}"

  echo "Building the server (the first time takes longer) ..."
  go build -o "$dir/api" ./cmd/api
  echo
  echo "  Server:         http://localhost:$PORT  (stop it with Ctrl+C)"
  echo "  Web interface:  run scripts/light.sh web in a second terminal"
  echo "  Sign in:        admin, password: cat .light/admin_password"
  echo
  exec "$dir/api"
}

web() {
  need npm "https://nodejs.org"
  cd frontend
  # After an update of the packages too
  if [ ! -e node_modules/.package-lock.json ] || [ package-lock.json -nt node_modules/.package-lock.json ]; then
    npm ci
  fi
  DEV_API_URL="http://localhost:$PORT" exec npm start
}

case "${1:-start}" in
  start) start ;;
  web) web ;;
  stop) "${compose[@]}" stop ;;
  reset)
    "${compose[@]}" down --volumes
    rm -rf -- "$dir"
    echo "Deleted the data of the light setup."
    ;;
  *)
    sed -n '2,15s/^# \{0,1\}//p' "$0" >&2
    exit 2
    ;;
esac
