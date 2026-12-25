#!/usr/bin/env bash
# Khoi phuc snapshot moi nhat (hoac snapshot chi dinh).
# Dung: bash scripts/restore.sh [duong-dan-snapshot.tar.gz]
# Sau khi restore: docker compose up -d --build   (hoac chay run_local.bat)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SNAP="${1:-}"
if [ -z "$SNAP" ]; then
  SNAP="$(ls -1t "$ROOT"/backups/adlab-snapshot-*.tar.gz 2>/dev/null | head -n 1 || true)"
fi
if [ -z "$SNAP" ] || [ ! -f "$SNAP" ]; then
  echo "[!] Khong tim thay snapshot. Chay truoc: bash scripts/backup.sh"
  exit 1
fi

echo "[*] Restore tu: $SNAP"
tar -xzf "$SNAP" -C "$ROOT"
echo "[+] Da restore source + config. Chay lai service de ap dung."
