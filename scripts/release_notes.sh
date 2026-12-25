#!/usr/bin/env bash
# Prints the notes of a release from CHANGELOG.md, and fails when something in
# the repository still names another version:
#   scripts/release_notes.sh 0.1.0
# A pre-release (0.2.0-rc.1) uses the notes of its version (0.2.0).
set -euo pipefail

version="${1:-}"
version="${version#v}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 <version, such as 0.1.0>" >&2
  exit 2
fi
base="${version%%-*}"
cd "$(dirname "$0")/.."

chart="$(sed -n 's/^appVersion: *"\(.*\)"/\1/p' charts/securestor/Chart.yaml)"
if [ "$chart" != "$base" ]; then
  echo "charts/securestor/Chart.yaml has appVersion \"$chart\", not \"$base\"" >&2
  exit 1
fi
notes="$(awk -v head="## $base" '$0 == head {on = 1; next} on && /^## / {exit} on' CHANGELOG.md)"
if [ -z "${notes//[[:space:]]/}" ]; then
  echo "CHANGELOG.md has no section \"## $base\"" >&2
  exit 1
fi
printf '%s\n' "$notes" | sed '/./,$!d'
