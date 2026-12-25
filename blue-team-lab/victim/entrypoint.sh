#!/bin/sh
set -e
mkdir -p /logs/nginx /logs/app
touch /logs/app/app.log
chmod 666 /logs/app/app.log 2>/dev/null || true

# Run the vulnerable app as unprivileged uid 1000 ("app").
su-exec app python3 -u /app/app.py >> /logs/app/app.stdout.log 2>&1 &

i=0
while [ "$i" -lt 50 ]; do
    if python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(('127.0.0.1',5000))==0 else 1)" 2>/dev/null; then
        break
    fi
    i=$((i + 1))
    sleep 0.1
done

exec nginx -g 'daemon off;'
