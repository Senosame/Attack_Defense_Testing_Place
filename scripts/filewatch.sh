#!/usr/bin/env bash
# Giam sat file bang inotifywait (Linux host/VM, hoac trong container co inotify-tools).
# Fallback khi khong co auditd. Dung:
#   bash scripts/filewatch.sh /app/flag /app
# Windows/Docker Desktop: dung truc tiep trong container:
#   docker compose exec vuln inotifywait -m -e access,open,attrib /app/flag
set -u

if ! command -v inotifywait >/dev/null 2>&1; then
  echo "[!] Thieu inotifywait. Cai dat: sudo apt install -y inotify-tools"
  exit 1
fi

ARGS=("$@")
if [ "${#ARGS[@]}" -eq 0 ]; then
  ARGS=(/app/flag /app)
fi

echo "[*] Watching: ${ARGS[*]}   (Ctrl+C de dung)"
exec inotifywait -m \
  -e access,open,attrib,modify,create,delete \
  --timefmt '%F %T' --format '%T %e %w%f' \
  "${ARGS[@]}"
