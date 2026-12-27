#!/usr/bin/env bash
# Builds the command line tools for every platform, as offered for download on
# the releases page:
#   scripts/build_tools.sh 1.4.0
#   -> dist/tools/securestor-cli_1.4.0_linux_amd64.tar.gz, …, SHA256SUMS
# The same commit and Go version give the same files.
set -euo pipefail

version="${1:-}"
version="${version#v}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "usage: $0 <version, such as 1.4.0 or 1.4.0-rc.1>" >&2
  exit 2
fi

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
out="$repo/dist/tools"
if [ -e "$out" ]; then
  echo "$out already exists; move it away first" >&2
  exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"
stamp="@$(git log -1 --format=%ct)"
export CGO_ENABLED=0 TZ=UTC

# Licenses of the Go modules inside a tool; most of them ask to be included
third_party_licenses() {
  echo "This program contains the following third-party software."
  printf '\n==== Go standard library\n\n'
  cat "$(go env GOROOT)/LICENSE"
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' "$1" |
    LC_ALL=C sort -u | while read -r path ver dir; do
      files="$(find "$dir" -maxdepth 1 -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) | LC_ALL=C sort)"
      if [ -z "$files" ]; then
        echo "no license file found for $path" >&2
        exit 1
      fi
      printf '\n==== %s %s\n\n' "$path" "$ver"
      while read -r f; do cat "$f"; echo; done <<< "$files"
    done
}

for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  export GOOS="${platform%/*}" GOARCH="${platform#*/}"
  for tool in securestor-cli securestor-migrate; do
    name="${tool}_${version}_${GOOS}_${GOARCH}"
    dir="$work/$name"
    mkdir "$dir"
    exe="$tool"
    if [ "$GOOS" = windows ]; then exe="$tool.exe"; fi
    go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$dir/$exe" "./cmd/$tool"
    cp LICENSE NOTICE "$dir/"
    third_party_licenses "./cmd/$tool" > "$dir/THIRD_PARTY_LICENSES.txt"
    chmod 755 "$dir" "$dir/$exe"
    chmod 644 "$dir/LICENSE" "$dir/NOTICE" "$dir/THIRD_PARTY_LICENSES.txt"
    find "$dir" -exec touch -d "$stamp" {} +
    if [ "$GOOS" = windows ]; then
      (cd "$work" && python3 -m zipfile -c "$out/$name.zip" "$name/")
    else
      tar --sort=name --owner=0 --group=0 --numeric-owner --format=ustar -C "$work" -cf - "$name" | gzip -n > "$out/$name.tar.gz"
    fi
    echo "$name"
  done
done
(cd "$out" && sha256sum -- * > "$work/SHA256SUMS" && mv "$work/SHA256SUMS" SHA256SUMS)
