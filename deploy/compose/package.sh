#!/bin/sh
# Builds the deployment bundle shipped to customers:
#
#   deploy/compose/package.sh 1.4.0 [registry]
#   -> dist/securestor-compose-1.4.0.tar.gz
#
# The bundle holds this directory's files plus the OPA policies and YARA
# rules, with SECURESTOR_VERSION (and the registry, if given) preset. Publish
# the images for that version first; for offline sites ship them too:
#   docker save <registry>/securestor-api:1.4.0 <registry>/securestor-frontend:1.4.0 \
#     postgres:16-alpine redis:7-alpine caddy:2.10-alpine openpolicyagent/opa:1.4.2 | gzip > images.tar.gz
set -eu
version=${1:?usage: package.sh <version> [registry]}
registry=${2:-}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)

name="securestor-compose-$version"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/$name"
mkdir -p "$out"

cp "$here/compose.yaml" "$here/Caddyfile" "$here/.env.example" "$here/README.md" \
	"$here/init.sh" "$here/backup.sh" "$here/restore.sh" "$out/"
cp -R "$repo/policies" "$out/policies"
rm -f "$out/policies/test-input.json"
cp -R "$repo/yara_rules" "$out/yara_rules"

sed -i.bak "s|^SECURESTOR_VERSION=.*|SECURESTOR_VERSION=$version|" "$out/.env.example"
if [ -n "$registry" ]; then
	sed -i.bak "s|^SECURESTOR_REGISTRY=.*|SECURESTOR_REGISTRY=$registry|" "$out/.env.example"
fi
rm -f "$out/.env.example.bak"
chmod +x "$out"/*.sh

mkdir -p "$repo/dist"
tar czf "$repo/dist/$name.tar.gz" -C "$work" "$name"
(cd "$repo/dist" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "dist/$name.tar.gz"
