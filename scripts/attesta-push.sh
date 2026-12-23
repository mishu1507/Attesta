#!/usr/bin/env bash
set -euo pipefail

# Zero-SSH Push Collector for Attesta
# Usage: ATTESTA_URL=http://127.0.0.1:8000 ATTESTA_TOKEN=<token> ./scripts/attesta-push.sh <asset_name> <rule_id> <package>

ASSET_NAME="${1:?asset_name required}"
RULE_ID="${2:?rule_id required}"
PACKAGE="${3:-nginx}"
ATTESTA_URL="${ATTESTA_URL:-http://127.0.0.1:8000}"
ATTESTA_TOKEN="${ATTESTA_TOKEN:?enrolled host token required}"

OS_ID=$(. /etc/os-release 2>/dev/null && echo "${ID}-${VERSION_ID}" | tr '[:upper:]' '[:lower:]')
PKG_VER=$(dpkg-query -W -f='${Version}' "$PACKAGE" 2>/dev/null || true)
CFG=""
if [ "$PACKAGE" = "nginx" ] && command -v nginx >/dev/null 2>&1; then
  CFG=$(nginx -T 2>/dev/null | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')
else
  CFG="null"
fi

TS=$(date +%s)
PRESENT="false"
[ -n "$PKG_VER" ] && PRESENT="true"

curl -fsS -X POST "${ATTESTA_URL}/api/collector/push" \
  -H "Content-Type: application/json" \
  -H "X-Attesta-Token: ${ATTESTA_TOKEN}" \
  -d "{\"asset_name\":\"${ASSET_NAME}\",\"rule_id\":\"${RULE_ID}\",\"timestamp\":${TS},\"facts\":{\"asset_type\":\"host\",\"os_id\":\"${OS_ID}\",\"package_present\":${PRESENT},\"package_version\":\"${PKG_VER}\",\"config_text\":${CFG}}}"
