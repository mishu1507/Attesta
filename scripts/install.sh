#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v python3 >/dev/null; then
  echo "Install Python 3.11+ or use docker compose up --build -d" >&2
  exit 1
fi
if [[ $# == 0 ]] && ! docker compose version >/dev/null 2>&1; then
  set -- local
fi
exec python3 scripts/start.py "$@"
