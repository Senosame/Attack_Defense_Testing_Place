#!/bin/bash
# Run all three attack scenarios sequentially (run inside attacker container)
set -u

echo "### [1/3] SQL injection"
/attacks/sqli.sh
sleep 1
echo
echo "### [2/3] Brute force"
/attacks/bruteforce.sh
sleep 1
echo
echo "### [3/3] Reverse shell"
/attacks/reverse_shell.sh
sleep 1
echo
echo "[*] All attacks finished. Check alerts in the defender container/logs."
