#!/usr/bin/env bash
# Builds and tests the open-source core the way it is published: a copy of this
# checkout without ee/, cmd/api/ee.go and frontend/src/ee/. The checkout itself
# is not changed.
#
#   scripts/test-community.sh          server: vet, build and unit tests
#   scripts/test-community.sh build    server: vet and build only
#   scripts/test-community.sh screens  frontend: build and tests (needs frontend/node_modules)
set -euo pipefail
cd "$(dirname "$0")/.."

copy=$(mktemp -d)
trap 'rm -rf -- "$copy"' EXIT
git ls-files -z --cached --others --exclude-standard -- . ':!ee' ':!cmd/api/ee.go' ':!frontend/src/ee' ':!.claude' |
  while IFS= read -r -d '' f; do if [ -e "$f" ]; then printf '%s\0' "$f"; fi; done |
  tar --null -T - -cf - | tar -xf - -C "$copy"
modules=$PWD/frontend/node_modules
cd "$copy"

if [ "${1:-}" = screens ]; then
  if [ -e frontend/src/ee ]; then
    echo "the copy still contains paid screens" >&2
    exit 1
  fi
  if [ ! -d "$modules" ]; then
    echo "run npm ci in frontend/ first" >&2
    exit 1
  fi
  cd frontend
  ln -s "$modules" node_modules
  # CI would turn lint warnings into errors; this checks that it builds
  CI='' DISABLE_ESLINT_PLUGIN=true GENERATE_SOURCEMAP=false npx react-scripts build &
  build=$!
  CI=true npx react-scripts test --watchAll=false --maxWorkers="${WORKERS:-50%}" || { wait "$build"; exit 1; }
  wait "$build"
  echo "Community screens: ok"
  exit
fi

if [ -e ee ] || grep -rqF --include='*.go' '"github.com/securestor/securestor/ee' cmd internal --exclude=boundary_test.go; then
  echo "the copy still contains or uses paid code" >&2
  exit 1
fi
go vet ./cmd/... ./internal/...
go build -o /dev/null ./cmd/api
echo "Community build: ok"
if [ "${1:-}" != build ]; then
  # Without a database: the integration tests run on the full build
  env -u TEST_DATABASE_URL go test ./cmd/... ./internal/... 2>&1 | grep -v 'no test files'
fi
