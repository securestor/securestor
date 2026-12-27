#!/usr/bin/env bash
# Checks that every commit of a pull request is signed off by its author, see
# CONTRIBUTING.md. Merge commits are left out.
#
#   scripts/check-dco.sh origin/main [HEAD]
set -euo pipefail

base="${1:?usage: check-dco.sh BASE [HEAD]}"
head="${2:-HEAD}"

commits="$(git rev-list --no-merges "$base..$head")"
failed=0
for commit in $commits; do
  author="$(git show -s --format='%an <%ae>' "$commit")"
  signers="$(git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$commit")"
  if ! grep -Fixq -- "$author" <<< "$signers"; then
    echo "Not signed off by its author: $(git show -s --format='%h %s' "$commit")" >&2
    echo "  expected: Signed-off-by: $author" >&2
    failed=1
  fi
done

if [ "$failed" -ne 0 ]; then
  echo >&2
  echo "To add the missing lines, run: git rebase --signoff $base" >&2
  echo "Then push the branch again with: git push --force-with-lease" >&2
  exit 1
fi
echo "All commits are signed off."
