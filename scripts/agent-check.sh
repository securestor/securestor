#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/agent-check.sh go [package ...]
  scripts/agent-check.sh frontend
  scripts/agent-check.sh all

Runs repository-standard checks for Go, the React frontend, or both.
Go package arguments are passed directly to `go test`; no arguments means ./...
EOF
}

run_go_checks() {
  if (($# == 0)); then
    go test ./...
  else
    go test "$@"
  fi
}

run_frontend_checks() {
  (
    cd frontend
    npm test -- --watchAll=false --passWithNoTests
    npm run build
  )
}

if (($# == 0)); then
  usage >&2
  exit 2
fi

area=$1
shift

case "$area" in
  go)
    run_go_checks "$@"
    ;;
  frontend)
    if (($# != 0)); then
      echo "frontend mode does not accept package arguments" >&2
      exit 2
    fi
    run_frontend_checks
    ;;
  all)
    if (($# != 0)); then
      echo "all mode does not accept package arguments" >&2
      exit 2
    fi
    run_go_checks
    run_frontend_checks
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "Unknown check area: $area" >&2
    usage >&2
    exit 2
    ;;
esac
