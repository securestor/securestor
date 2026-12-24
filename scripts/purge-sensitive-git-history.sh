#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

execute=false
push=false
if [ "${1:-}" = "--execute" ]; then
  execute=true
elif [ "${1:-}" != "" ]; then
  echo "Usage: $0 [--execute] [--execute --push]" >&2
  exit 2
fi
if [ "${2:-}" = "--push" ]; then
  push=true
fi

if [ "$execute" != true ]; then
  echo "Dry run: no refs or working files will be rewritten."
  echo "Run '$0 --execute' after creating an external backup."
  git rev-list --objects --all \
    | grep -E '(^|/)(\.env($|\.)|\.jwt_token\.env|secrets?/|certs/|[^/]+\.(pem|key|p12|pfx|jks|der|cer|crt)$)|test_vulnerable_artifacts/leaked-secrets-sample\.env' \
    | grep -vE '(^|/)\.env(\.[^.]+)?\.example$' \
    || true
  exit 0
fi

if [ -n "$(git status --porcelain)" ]; then
  echo "Refusing rewrite with local changes. Commit or stash them first." >&2
  exit 1
fi

if ! command -v git-filter-repo >/dev/null 2>&1; then
  echo "git-filter-repo is required. Install it, then rerun this script." >&2
  exit 1
fi

stamp=$(date -u +%Y%m%dT%H%M%SZ)
backup="sensitive-history-backup-${stamp}.bundle"
umask 077
git bundle create "../${backup}" --all
echo "Created backup: ../${backup}"

git filter-repo --force --sensitive-data-removal \
  --invert-paths \
  --path .env \
  --path .env.local \
  --path .env.production \
  --path .env.production.local \
  --path .env.development \
  --path .env.test \
  --path .env.test.local \
  --path .jwt_token.env \
  --path frontend/.env \
  --path frontend/.env.local \
  --path scripts/test_privacy_config.env \
  --path test_vulnerable_artifacts/leaked-secrets-sample.env \
  --path-glob 'certs/**' \
  --path-glob 'secrets/**' \
  --path-glob '*.pem' \
  --path-glob '*.key' \
  --path-glob '*.p12' \
  --path-glob '*.pfx' \
  --path-glob '*.jks' \
  --path-glob '*.der' \
  --path-glob '*.cer' \
  --path-glob '*.crt'

./scripts/check-sensitive-git-paths.sh

echo "History rewrite complete locally."
if [ "$push" = true ]; then
  echo "Force-pushing rewritten branches..."
  git push --force-with-lease --all origin
  git push --force-with-lease --tags origin
else
  echo "No remote push performed. Rehearse with: git push --dry-run --force-with-lease --all origin"
fi
