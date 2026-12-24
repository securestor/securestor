#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

staged_or_tracked=$(git diff --cached --name-only --diff-filter=ACMR 2>/dev/null)
tracked=$(git ls-files)
paths=$(printf '%s\n%s\n' "$staged_or_tracked" "$tracked" | sort -u | grep -v '^$' || true)

blocked=0
while IFS= read -r path; do
  [ -n "$path" ] || continue
  case "$path" in
    .env|.env.*|frontend/.env|frontend/.env.*|scripts/*.env|secrets/*|certs/*|*.pem|*.key|*.p12|*.pfx|*.jks|*.der|*.cer|*.crt)
      case "$path" in
        .env.example|.env.*.example|frontend/.env.example|frontend/.env.*.example)
          ;;
        internal/license/trustedkeys/*.pem)
          # License-signing PUBLIC keys are compiled into releases. Read the
          # staged content, which is what gets committed.
          content=$(git show ":$path")
          if [ "$(grep -c -- '-----BEGIN ' <<< "$content")" != 1 ] ||
             ! grep -q -- '^-----BEGIN PUBLIC KEY-----' <<< "$content"; then
            printf 'ERROR: %s must hold one PUBLIC key and nothing else\n' "$path" >&2
            blocked=1
          fi
          ;;
        *)
          printf 'ERROR: sensitive path is tracked or staged: %s\n' "$path" >&2
          blocked=1
          ;;
      esac
      ;;
  esac
done <<< "$paths"

if [ "$blocked" -ne 0 ]; then
  echo "Remove sensitive files with 'git rm --cached' and use external secret storage." >&2
  exit 1
fi

echo "Sensitive Git path check passed."
