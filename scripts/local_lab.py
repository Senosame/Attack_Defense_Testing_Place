#!/usr/bin/env python3
"""Chay demo lab KHONG can Docker/VM (Windows/macOS/Linux co Python + Flask).

Chay tu thu muc ad-lab, dung Python cua .venv da cai Flask:
    Windows:  .venv\\Scripts\\python.exe scripts\\local_lab.py
    Linux  :  .venv/bin/python scripts/local_lab.py

Script se:
  1. Chay app.py (ban lo hong) o cong 5000
  2. Chay checker  -> phai PASS het (service dung chuc nang)
  3. Chay attack   -> thay flag bi lo (path traversal + command injection)
  4. Chay app_fixed.py (ban da va) o cong 5001
  5. Chay checker vao ban da va -> van PASS het
  6. Chay attack vao ban da va   -> khong lay duoc flag
  7. In cac dong log dang ngo cua service (phat hien tan cong)

Luu y: che do local KHONG mo phong duoc phan quyen Linux (non-root, chmod 600).
Muon thu lop phong thu do thi chay Docker/Linux (xem README.md).
"""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

# Console Windows (cp1258/cp1252...) co the khong in duoc duong dan co dau tieng Viet.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import attack  # noqa: E402
import checker  # noqa: E402

VULN_APP = ROOT / "vuln-app" / "app.py"
FIXED_APP = ROOT / "vuln-app" / "app_fixed.py"
LOG_DIR = ROOT / "logs"


def wait_up(url, proc, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def start_app(script: Path, port: int, log_file: Path):
    env = os.environ.copy()
    env["PORT"] = str(port)
    env["PYTHONUNBUFFERED"] = "1"
    LOG_DIR.mkdir(exist_ok=True)
    log = open(log_file, "wb")
    proc = subprocess.Popen(
        [sys.executable, str(script)],
        cwd=str(ROOT),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    ok = wait_up(f"http://127.0.0.1:{port}/", proc)
    return proc, log, ok


def stop_app(proc, log):
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        log.close()
    except Exception:
        pass


def suspicious_from_log(log_file: Path):
    print("\n--- [LOG] Cac request dang ngo trong log service (phat hien tan cong):")
    if not log_file.exists():
        print("    (khong co log)")
        return
    text = log_file.read_text(encoding="utf-8", errors="replace")
    hits = [
        line.strip()
        for line in text.splitlines()
        if "flag" in line.lower() and ("GET /" in line or "POST /" in line)
    ]
    if not hits:
        print("    (khong thay dong log dang ngo)")
    for line in hits[-6:]:
        print("    " + line[:220])


def banner(title):
    print("\n" + "=" * 62)
    print(title)
    print("=" * 62)


def run_phase(name, app_script: Path, port: int, log_name: str, expect_leak: bool):
    url = f"http://127.0.0.1:{port}"
    log_file = LOG_DIR / log_name
    banner(f"{name}  ({app_script.name}, {url})")
    print(f"[*] Khoi dong {app_script.name} o cong {port} ...")
    proc, log, ok = start_app(app_script, port, log_file)
    if not ok:
        stop_app(proc, log)
        print(f"[!] Khong khoi dong duoc app (port {port} dang bi chiem hoac thieu Flask?).")
        print(f"    Kiem tra log: {log_file}")
        print("    Goi y: dung dung Python cua .venv (xem README.md).")
        return None

    try:
        banner("CHECKER (gia lap scorer)")
        passed, total = checker.run_checks(url)
        checker_ok = passed == total

        banner("ATTACK (chi danh vao localhost cua ban)")
        leaked = attack.run_attack(url)

        banner("PHAT HIEN QUA LOG")
        suspicious_from_log(log_file)

        return {
            "checker_ok": checker_ok,
            "leaked": leaked,
            "expected": expect_leak,
            "ok": checker_ok and (leaked == expect_leak),
        }
    finally:
        stop_app(proc, log)


def main():
    print("AD-Lab local demo (khong can Docker/VM)")
    print(f"Project: {ROOT}")

    results = {}

    results["vuln"] = run_phase(
        "PHAN 1: BASELINE - code CO lo hong", VULN_APP, 5000, "vuln.log", expect_leak=True
    )
    if results["vuln"] is None:
        return 1

    results["fixed"] = run_phase(
        "PHAN 2: HARDENED - code DA VA", FIXED_APP, 5001, "fixed.log", expect_leak=False
    )

    banner("TONG KET")
    labels = [
        ("vuln", "Code lo hong : checker PASS + attack lay duoc flag"),
        ("fixed", "Code da va   : checker PASS + attack KHONG lay duoc flag"),
    ]
    all_ok = True
    for key, label in labels:
        res = results.get(key)
        if res is None:
            print(f"[SKIP] {label} (khong chay duoc)")
            all_ok = False
            continue
        status = "OK" if res["ok"] else "XEM LAI"
        print(
            f"[{status}] {label}  "
            f"(checker={'PASS' if res['checker_ok'] else 'FAIL'}, flag_leaked={res['leaked']})"
        )
        all_ok = all_ok and res["ok"]

    print("\nGhi chu: che do local chi kiem tra lop CODE (va + checker).")
    print("Lop non-root + chmod 600 flag chi mo phong duoc tren Docker/Linux (xem README.md).")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
