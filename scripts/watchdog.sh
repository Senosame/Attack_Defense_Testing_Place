#!/usr/bin/env bash
# Watchdog don gian cho lab: chay tren HOST/VM co Docker CLI (Linux / WSL / Git Bash).
# Kiem tra HTTP dinh ky; neu FAIL thi restart container va ghi log.
#
# Dung:
#   bash scripts/watchdog.sh
#   TARGET=http://localhost:5001/ CONTAINER=ad-vuln-hardened bash scripts/watchdog.sh
set -u

TARGET="${TARGET:-http://localhost:5000/}"
CONTAINER="${CONTAINER:-ad-vuln}"
INTERVAL="${INTERVAL:-5}"
LOG="${LOG:-$(cd "$(dirname "$0")/.." && pwd)/watchdog.log}"

echo "[*] Watchdog: target=$TARGET container=$CONTAINER interval=${INTERVAL}s"
echo "[*] Log: $LOG   (Ctrl+C de dung)"
while true; do
  ts="$(date -Is)"
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$TARGET" || true)"
  if [ "$code" = "200" ]; then
    echo "$ts [UP]   http=$code" >> "$LOG"
  else
    echo "$ts [DOWN] http=$code -> docker restart $CONTAINER" | tee -a "$LOG"
    docker restart "$CONTAINER" >/dev/null 2>&1 || echo "$ts [ERR]  docker restart failed" | tee -a "$LOG"
    sleep 2
  fi
  sleep "$INTERVAL"
done
