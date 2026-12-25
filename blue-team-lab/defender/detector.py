#!/usr/bin/env python3
"""Log-based attack detector for the ADCTF blue-team lab.

Inputs (tail -f style):
  /logs/nginx/access.log   JSON lines from nginx
  /logs/app/app.log        JSON lines from the vulnerable app
  /logs/audit/audit.log    auditd-style EXECVE lines from the ftrace sensor
Outputs:
  /logs/alerts/alerts.jsonl  machine-readable alerts
  /logs/alerts/alerts.log    human-readable alerts
"""
import json
import os
import re
import sys
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote_plus

NGINX_LOG = os.environ.get("NGINX_LOG", "/logs/nginx/access.log")
APP_LOG = os.environ.get("APP_LOG", "/logs/app/app.log")
AUDIT_LOG = os.environ.get("AUDIT_LOG", "/logs/audit/audit.log")
ALERT_DIR = os.environ.get("ALERT_DIR", "/logs/alerts")
ALERT_JSONL = os.path.join(ALERT_DIR, "alerts.jsonl")
ALERT_TEXT = os.path.join(ALERT_DIR, "alerts.log")
VICTIM_IP = os.environ.get("VICTIM_IP", "172.28.0.10")
POLL_INTERVAL = 0.2

BRUTE_WINDOW = 30.0
BRUTE_THRESHOLD = 5
BRUTE_SUCCESS_WINDOW = 60.0
BRUTE_SUCCESS_MIN_FAILS = 3

SQLI_PATTERNS = [
    ("union_select", re.compile(r"\bunion\b[\s+/*]*(?:all[\s+/*]*)?\bselect\b", re.I)),
    ("tautology_or", re.compile(r"['\"]\s*(?:or|&&|\|\|)\s+['\"]?\s*\w+['\"]?\s*=\s*['\"]?\w+", re.I)),
    ("sql_comment", re.compile(r"(--\s|#|/\*)", re.I)),
    ("time_based", re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(", re.I)),
    ("information_schema", re.compile(r"\binformation_schema\b", re.I)),
    ("stacked_query", re.compile(r";\s*(?:select|insert|update|delete|drop|alter|create)\b", re.I)),
    ("file_access", re.compile(r"\b(?:load_file|into\s+outfile|into\s+dumpfile)\b", re.I)),
    ("select_from", re.compile(r"\bselect\b.+\bfrom\b", re.I)),
    ("quote_in_search", re.compile(r"['\"]")),
]

SHELL_META_RE = re.compile(r"(;|&&|\|\||\||\$\(|`|\n)")
BENIGN_PING_RE = re.compile(
    r"^(?:/bin/|/usr/bin/)?(?:sh|ash|dash|bash)\s+-c\s+ping\s+-c\s+1\s+-W\s+1\s+[A-Za-z0-9_.:-]+\s*$"
)
BENIGN_PING_EXE_RE = re.compile(
    r"^(?:/bin/|/usr/bin/)?ping\s+-c\s+1\s+-W\s+1\s+[A-Za-z0-9_.:-]+\s*$"
)
REVERSE_SHELL_RE = re.compile(
    r"(/dev/(?:tcp|udp)/|"
    r"\b(?:bash|sh|ash|dash|zsh)\s+-i\b|"
    r"\bnc(?:at)?\b[^\n]*\s-e\b|"
    r"\bsocat\b[^\n]*\bexec:|"
    r"\bmkfifo\b[^\n]*\b(?:nc|ncat)\b|"
    r"\bpython[0-9.]*\b[^\n]*\bsocket\b[^\n]*\bconnect\b|"
    r"\bperl\b[^\n]*\bsocket\b)",
    re.I,
)
SUSPICIOUS_PROGS = {
    "sh", "ash", "dash", "bash", "zsh", "nc", "ncat", "netcat",
    "curl", "wget", "python3", "python", "perl", "socat",
}
AUDIT_RE = re.compile(
    r'^type=EXECVE msg=audit\(([^)]+)\): pid=(\d+) ppid=(\d+) uid=(\d+) gid=(\d+) '
    r'comm=("(?:\\.|[^"])*") exe=("(?:\\.|[^"])*") cmdline=("(?:\\.|[^"])*")'
)


def iso_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Detector:
    def __init__(self):
        os.makedirs(ALERT_DIR, exist_ok=True)
        self.failures = defaultdict(deque)  # src_ip -> deque[(ts, username)]
        self.last_alert = {}

    def _recently(self, key, window):
        now = time.time()
        last = self.last_alert.get(key)
        if last is not None and now - last < window:
            return True
        self.last_alert[key] = now
        return False

    def alert(self, rule, severity, source, src_ip, summary, evidence=None):
        rec = {
            "ts": iso_now(),
            "rule": rule,
            "severity": severity,
            "source": source,
            "src_ip": src_ip,
            "summary": summary,
            "evidence": evidence or {},
        }
        line = json.dumps(rec, ensure_ascii=False)
        try:
            with open(ALERT_JSONL, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            with open(ALERT_TEXT, "a", encoding="utf-8") as fh:
                fh.write(f"{rec['ts']} [{severity.upper():8}] {rule:20} src={src_ip} {summary}\n")
        except OSError as exc:
            print(f"detector: alert write failed: {exc}", file=sys.stderr, flush=True)
        print(f"[ALERT] {line}", flush=True)

    # ---------- nginx access log ----------
    def handle_nginx(self, raw):
        try:
            rec = json.loads(raw)
        except ValueError:
            return
        ip = str(rec.get("remote_addr", "?"))
        uri = str(rec.get("uri", ""))
        method = rec.get("method", "")
        status = rec.get("status")

        decoded = unquote_plus(unquote_plus(uri))
        path, _, query = decoded.partition("?")
        norm_path = path.rstrip("/") or "/"

        # SQL injection signatures in /search requests
        if norm_path == "/search":
            for name, pat in SQLI_PATTERNS:
                if pat.search(decoded):
                    if not self._recently(("SQLI_ATTEMPT", ip, uri), 30):
                        self.alert(
                            "SQLI_ATTEMPT", "high", "nginx", ip,
                            f"SQL injection signature '{name}' in {method} request",
                            {"uri": uri, "decoded": decoded[:500], "pattern": name, "status": status},
                        )
                    break

        # Command injection in /ping host parameter
        if norm_path == "/ping" and query:
            host = parse_qs(query, keep_blank_values=True).get("host", [""])[0]
            if host and not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
                if not self._recently(("COMMAND_INJECTION", ip, host), 30):
                    self.alert(
                        "COMMAND_INJECTION", "high", "nginx", ip,
                        "Shell metacharacters in /ping host parameter",
                        {"uri": uri, "decoded": decoded[:500], "status": status},
                    )

    # ---------- application log ----------
    def handle_app(self, raw):
        try:
            rec = json.loads(raw)
        except ValueError:
            return
        event = rec.get("event")
        ip = str(rec.get("src_ip", "?"))
        now = time.time()

        if event == "login_failed":
            dq = self.failures[ip]
            dq.append((now, str(rec.get("username", ""))))
            while dq and now - dq[0][0] > BRUTE_WINDOW:
                dq.popleft()
            count = len(dq)
            if count >= BRUTE_THRESHOLD and (count == BRUTE_THRESHOLD or count % BRUTE_THRESHOLD == 0):
                users = sorted({u for _, u in dq})
                self.alert(
                    "BRUTE_FORCE", "high", "app", ip,
                    f"{count} failed logins from {ip} in {int(BRUTE_WINDOW)}s",
                    {
                        "failure_count": count,
                        "window_seconds": BRUTE_WINDOW,
                        "usernames": users[:10],
                    },
                )
        elif event == "login_ok":
            username = str(rec.get("username", ""))
            dq = self.failures[ip]
            while dq and now - dq[0][0] > BRUTE_SUCCESS_WINDOW:
                dq.popleft()
            fails = len(dq)
            if fails >= BRUTE_SUCCESS_MIN_FAILS:
                if not self._recently(("BRUTE_FORCE_SUCCESS", ip, username), 60):
                    self.alert(
                        "BRUTE_FORCE_SUCCESS", "critical", "app", ip,
                        f"Successful login for '{username}' after {fails} failures in {int(BRUTE_SUCCESS_WINDOW)}s",
                        {
                            "username": username,
                            "role": rec.get("role"),
                            "recent_failures": fails,
                        },
                    )
                dq.clear()
        elif event == "sqli_error":
            q = str(rec.get("q", ""))
            if not self._recently(("SQLI_ERROR", ip, q), 30):
                self.alert(
                    "SQLI_ERROR", "high", "app", ip,
                    "Database error triggered by /search input",
                    {"q": q[:300], "error": str(rec.get("error", ""))[:300]},
                )

    # ---------- exec sensor (auditd-style EXECVE) ----------
    def handle_audit(self, raw):
        match = AUDIT_RE.match(raw)
        if not match:
            return
        try:
            comm = json.loads(match.group(6))
            exe = json.loads(match.group(7))
            cmdline = json.loads(match.group(8))
        except ValueError:
            return
        pid = match.group(2)
        ppid = match.group(3)
        uid = match.group(4)
        prog = os.path.basename(cmdline.split(" ", 1)[0]) if cmdline else comm

        if "/app/app.py" in cmdline:
            return  # expected service process

        if REVERSE_SHELL_RE.search(cmdline):
            if not self._recently(("REVERSE_SHELL", pid, cmdline[:200]), 30):
                self.alert(
                    "REVERSE_SHELL", "critical", "audit-sensor", VICTIM_IP,
                    f"Reverse shell payload executed (pid={pid}, uid={uid})",
                    {
                        "pid": int(pid), "ppid": int(ppid), "uid": uid,
                        "comm": comm, "exe": exe, "cmdline": cmdline[:500],
                    },
                )
            return

        if BENIGN_PING_RE.match(cmdline) or BENIGN_PING_EXE_RE.match(cmdline):
            return

        if uid == "1000" and prog in {"sh", "ash", "dash", "bash", "zsh"} and SHELL_META_RE.search(cmdline):
            if not self._recently(("COMMAND_INJECTION", pid, cmdline[:200]), 30):
                self.alert(
                    "COMMAND_INJECTION", "high", "audit-sensor", VICTIM_IP,
                    f"Suspicious shell command executed by web user (pid={pid})",
                    {
                        "pid": int(pid), "ppid": int(ppid), "uid": uid,
                        "comm": comm, "exe": exe, "cmdline": cmdline[:500],
                    },
                )
            return

        if uid == "1000" and (prog in SUSPICIOUS_PROGS or comm in {"nc", "ncat", "curl", "wget"}):
            if not self._recently(("SUSPICIOUS_EXEC", pid, cmdline[:200]), 30):
                self.alert(
                    "SUSPICIOUS_EXEC", "medium", "audit-sensor", VICTIM_IP,
                    f"Unexpected process executed by web user: {prog or comm}",
                    {
                        "pid": int(pid), "ppid": int(ppid), "uid": uid,
                        "comm": comm, "exe": exe, "cmdline": cmdline[:500],
                    },
                )


class Tailer:
    """Follow a file by polling; handles creation, rotation and truncation."""

    def __init__(self, path):
        self.path = path
        self.fh = None
        self.inode = None
        self.buf = b""

    def _open(self, seek_end):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if self.fh is not None:
            try:
                self.fh.close()
            except OSError:
                pass
        self.fh = open(self.path, "rb")
        self.inode = st.st_ino
        self.buf = b""
        if seek_end:
            self.fh.seek(st.st_size)

    def poll(self):
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            if self.fh is not None:
                try:
                    self.fh.close()
                except OSError:
                    pass
                self.fh = None
                self.inode = None
            return []
        if self.fh is None:
            self._open(seek_end=False)
            return []
        if st.st_ino != self.inode or st.st_size < self.fh.tell():
            self._open(seek_end=False)
        data = self.fh.read()
        if not data:
            return []
        self.buf += data
        parts = self.buf.split(b"\n")
        self.buf = parts.pop()
        out = []
        for part in parts:
            line = part.decode("utf-8", "replace").strip()
            if line:
                out.append(line)
        return out


def main():
    detector = Detector()
    tailers = {
        "nginx": Tailer(NGINX_LOG),
        "app": Tailer(APP_LOG),
        "audit": Tailer(AUDIT_LOG),
    }
    handlers = {
        "nginx": detector.handle_nginx,
        "app": detector.handle_app,
        "audit": detector.handle_audit,
    }
    print(
        f"[*] defender started; watching nginx={NGINX_LOG} app={APP_LOG} audit={AUDIT_LOG}",
        flush=True,
    )
    while True:
        try:
            for name, tailer in tailers.items():
                for line in tailer.poll():
                    try:
                        handlers[name](line)
                    except Exception as exc:  # never crash on one bad line
                        print(f"detector: handler error ({name}): {exc}", file=sys.stderr, flush=True)
            time.sleep(POLL_INTERVAL)
        except KeyboardInterrupt:
            break


if __name__ == "__main__":
    main()
