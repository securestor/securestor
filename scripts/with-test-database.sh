#!/usr/bin/env bash
# Gives every Go test package a database of its own, so that packages can run at the
# same time without changing each other's tables:
#
#   export TEST_DATABASE_URL='postgres://user:password@localhost:5432/postgres?sslmode=disable'
#   go test -exec "$PWD/scripts/with-test-database.sh" ./cmd/... ./internal/...
#
# The user in the URL must be allowed to create databases. Each database is new, named
# securestor_test_…, and dropped after the package's tests.
#
# "out of shared memory": the packages together need more locks than PostgreSQL's
# default allows. Start the server with -c max_locks_per_transaction=512.
set -euo pipefail

if [ -z "${TEST_DATABASE_URL:-}" ]; then
  exec "$@"
fi
server=$TEST_DATABASE_URL
name="securestor_test_$(basename "$1" .test | tr -c 'a-z0-9\n' '_')_$$"
query=''
case "$server" in *\?*) query="?${server#*\?}" ;; esac
base=${server%%\?*}

psql "$server" -qXc "CREATE DATABASE $name" >&2
status=0
TEST_DATABASE_URL="${base%/*}/$name$query" "$@" || status=$?
psql "$server" -qXc "DROP DATABASE IF EXISTS $name WITH (FORCE)" >&2 || echo "could not drop $name" >&2
exit "$status"
