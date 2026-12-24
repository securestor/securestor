#!/bin/sh
# Writes the frontend's deployment settings (config.js) from the environment
# at container start, so one image serves any domain. Run by the official
# nginx image's entrypoint, before nginx starts.
set -eu

out=${SECURESTOR_CONFIG_OUT:-/usr/share/nginx/html/config.js}

# Allow only characters valid in host names and tenant slugs, so the values
# cannot break out of the JavaScript string.
clean() {
	printf '%s' "$1" | tr -cd 'A-Za-z0-9.-'
}

base=$(clean "${SECURESTOR_BASE_DOMAIN:-}")
tenant=$(clean "${SECURESTOR_DEFAULT_TENANT:-}")

{
	echo "// Generated at container start by 40-securestor-config.sh"
	echo "window.__SECURESTOR_CONFIG__ = {"
	[ -n "$base" ] && echo "  baseDomain: \"$base\","
	[ -n "$tenant" ] && echo "  defaultTenant: \"$tenant\","
	echo "};"
} > "$out"

echo "40-securestor-config.sh: baseDomain=${base:-<build default>} defaultTenant=${tenant:-<build default>}"
