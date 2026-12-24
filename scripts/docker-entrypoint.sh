#!/bin/sh
# Entrypoint of the API image. Runs the API as the unprivileged "securestor"
# user (uid 1000).
#
# Started as root (the default), it first gives the paths the API writes to
# that user, then drops root with su-exec. Volumes created by older images,
# which ran as root, are converted on the first start; later starts only check
# the top directory, so they stay fast. Started as a non-root user (e.g.
# Kubernetes runAsUser: 1000), it runs the API directly.
set -eu

APP_USER=securestor

app_uid=$(id -u "$APP_USER")

own() {
	dir=$1
	[ -n "$dir" ] || return 0
	mkdir -p "$dir"
	[ "$(stat -c %u "$dir")" = "$app_uid" ] && return 0
	echo "docker-entrypoint: giving $dir to $APP_USER (one-time; can take a while on a large store)"
	# -depth: the top directory changes owner last, so an interrupted run is
	# finished on the next start instead of being skipped.
	find "$dir" -depth ! -user "$APP_USER" -exec chown -h "$APP_USER:$APP_USER" {} +
}

# ClamAV signatures: without them every malware scan fails (and the scan
# result says so). freshclam runs as a daemon that checks for updates 12 times
# a day. Set CLAMAV_FRESHCLAM=false where the database is provided another way,
# for example in an air-gapped site.
start_freshclam() {
	[ "${CLAMAV_FRESHCLAM:-true}" = "false" ] && return 0
	[ "${SCAN_EXECUTION:-embedded}" = "worker" ] && return 0 # the scan workers have their own
	command -v freshclam >/dev/null 2>&1 || return 0
	conf=$(mktemp)
	{
		echo "DatabaseDirectory ${CLAMAV_DATABASE_PATH:-/var/lib/clamav}"
		echo "DatabaseMirror database.clamav.net"
		echo "Checks 12"
		echo "Foreground no"
		if [ "$(id -u)" = "0" ]; then
			echo "DatabaseOwner $APP_USER"
		fi
	} >"$conf"
	chmod 0644 "$conf"
	# Without the API's secrets: scanners run as the same user and could read
	# them from this long-running process
	if ! env -i PATH="$PATH" HOME="${HOME:-/}" ${TZ:+TZ="$TZ"} \
		${HTTP_PROXY:+HTTP_PROXY="$HTTP_PROXY"} ${HTTPS_PROXY:+HTTPS_PROXY="$HTTPS_PROXY"} ${NO_PROXY:+NO_PROXY="$NO_PROXY"} \
		${http_proxy:+http_proxy="$http_proxy"} ${https_proxy:+https_proxy="$https_proxy"} ${no_proxy:+no_proxy="$no_proxy"} \
		${SSL_CERT_FILE:+SSL_CERT_FILE="$SSL_CERT_FILE"} ${CURL_CA_BUNDLE:+CURL_CA_BUNDLE="$CURL_CA_BUNDLE"} \
		freshclam --config-file="$conf" --daemon >/dev/null 2>&1; then
		echo "docker-entrypoint: freshclam could not start; malware scans will report a missing signature database"
	fi
}

if [ "$(id -u)" != "0" ]; then
	start_freshclam
	exec "$@"
fi

own "${STORAGE_PATH:-/app/storage}"
own /app/data
own /app/logs
own "${CLAMAV_DATABASE_PATH:-/var/lib/clamav}"
own "${GRYPE_DB_CACHE_DIR:-/app/cache/grype}"
own "${DEPSCAN_DB_DIR:-/app/cache/depscan}"
[ -n "${TMPDIR:-}" ] && own "$TMPDIR"

# Erasure-coded shard directories (comma-separated)
if [ -n "${ERASURE_SHARD_PATHS:-}" ]; then
	echo "$ERASURE_SHARD_PATHS" | tr ',' '\n' | while read -r shard; do
		shard=$(echo "$shard" | tr -d '[:space:]')
		own "$shard"
	done
fi

start_freshclam
exec su-exec "$APP_USER" "$@"
