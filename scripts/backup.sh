#!/usr/bin/env bash
# Backup source + config cua lab thanh file tar.gz trong backups/
# Dung: bash scripts/backup.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/backups"
mkdir -p "$DEST"
STAMP="$(date +%Y%m%d-%H%M%S)"
OUT="$DEST/adlab-snapshot-$STAMP.tar.gz"

tar -czf "$OUT" -C "$ROOT" \
  --exclude='.venv' \
  --exclude='__pycache__' \
  --exclude='logs' \
  --exclude='backups' \
  --exclude='*.log' \
  vuln-app docker-compose.yml scripts docs

echo "[+] Backup: $OUT"
