#!/bin/sh
# Downloads for the image build that survive dropped connections.
#
#   docker-retry.sh fetch <url> <sha256> <new file>   continues where it stopped, then checks the sum
#   docker-retry.sh run <command> [arguments]         repeats a command that downloads by itself
set -u
tries=${RETRY_TRIES:-8}
pause=${RETRY_PAUSE:-5}

repeat() {
  n=1
  until "$@"; do
    if [ "$n" -ge "$tries" ]; then
      echo "failed $tries times: $*" >&2
      return 1
    fi
    echo "interrupted, trying again ($n of $tries)" >&2
    n=$((n + 1))
    sleep "$pause"
  done
}

case "${1:-}" in
  fetch)
    url=$2 sum=$3 file=$4
    if [ -e "$file" ]; then
      echo "$file already exists" >&2
      exit 1
    fi
    # A connection that delivers almost nothing for 30 seconds counts as dropped
    repeat curl -sSfL --connect-timeout 20 --speed-limit 1000 --speed-time 30 -C - -o "$file" "$url" || exit 1
    echo "$sum  $file" | sha256sum -c - || exit 1
    ;;
  run)
    shift
    repeat "$@"
    ;;
  *)
    echo "usage: $0 fetch <url> <sha256> <new file> | run <command>" >&2
    exit 2
    ;;
esac
