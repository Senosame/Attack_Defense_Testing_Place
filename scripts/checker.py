#!/usr/bin/env python3
"""Checker gia lap scorer cho AD-Lab Notes Service.

Chi dung thu vien chuan, chay duoc tren Windows/Linux/Docker.

Vi du:
    python scripts/checker.py
    python scripts/checker.py http://127.0.0.1:5001
    TARGET=http://vuln-hardened:5000 python3 /lab/checker.py
    python3 /lab/checker.py http://vuln:5000

Tieu chi: checker PASS = service con dung chuc nang.
Phong thu tot = checker PASS + attack KHONG lay duoc flag.
"""
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TARGET = "http://127.0.0.1:5000"

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _http(target, method, path, data=None, timeout=5.0):
    url = target + path
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except Exception as exc:  # connection refused, timeout, ...
        return 0, str(exc)


def run_checks(target=None):
    """Chay bo check, in ket qua, tra ve (passed, total)."""
    target = (target or os.environ.get("TARGET") or DEFAULT_TARGET).rstrip("/")
    results = []

    def check(name, ok, detail=""):
        results.append(bool(ok))
        line = f"[{'PASS' if ok else 'FAIL'}] {name}"
        if not ok and detail:
            line += f"  ({detail})"
        print(line)

    print(f"[*] Checker target: {target}")

    status, body = _http(target, "GET", "/")
    check(
        "GET / tra ve 200 + ten service",
        status == 200 and "AD-Lab Notes Service" in body,
        f"status={status}",
    )

    status, body = _http(target, "POST", "/login", {"username": "guest", "password": "guest"})
    check(
        "POST /login guest/guest",
        status == 200 and "Welcome guest" in body,
        f"status={status}",
    )

    status, body = _http(
        target, "POST", "/login", {"username": "admin", "password": "S3cr3tAdm1n!"}
    )
    check(
        "POST /login admin/S3cr3tAdm1n!",
        status == 200 and "Welcome admin" in body,
        f"status={status}",
    )

    status, body = _http(
        target, "POST", "/login", {"username": "admin", "password": "wrong-password"}
    )
    check(
        "POST /login sai mat khau -> 401",
        status == 401 and "Welcome" not in body,
        f"status={status}",
    )

    status, body = _http(target, "GET", "/search?q=hello")
    check(
        "GET /search?q=hello",
        status == 200 and "hello world" in body.lower(),
        f"status={status}",
    )

    status, body = _http(target, "GET", "/download?file=welcome.txt")
    check(
        "GET /download?file=welcome.txt",
        status == 200 and "Welcome to the lab" in body,
        f"status={status}",
    )

    status, body = _http(target, "GET", "/ping?host=127.0.0.1")
    ping_ok = status == 200 and "127.0.0.1" in body and "packet" in body.lower()
    check("GET /ping?host=127.0.0.1", ping_ok, f"status={status}")

    passed = sum(results)
    total = len(results)
    print(f"[*] Ket qua: {passed}/{total} PASS")
    return passed, total


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else None
    passed, total = run_checks(target)
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
