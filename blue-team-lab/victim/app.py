#!/usr/bin/env python3
"""Deliberately vulnerable web app for the ADCTF blue-team lab.

Endpoints:
  GET  /                    index page
  GET  /health              liveness probe
  GET  /search?q=...        VULNERABLE to SQL injection (raw string SQL)
  POST /login               weak login target (no rate-limit, brute-forceable)
  GET  /ping?host=...       VULNERABLE to command injection (shell=True)
"""
import json
import os
import sqlite3
import subprocess
import sys
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_FILE = os.environ.get("APP_LOG", "/logs/app/app.log")
DB_FILE = os.environ.get("APP_DB", "/app/data.db")
HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "5000"))

_log_lock = threading.Lock()

INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>ADCTF Lab App</title></head>
<body>
<h1>ADCTF Blue-Team Lab - Vulnerable App</h1>
<p>This service is intentionally vulnerable. For lab use only.</p>
<ul>
  <li><a href="/search?q=alice">GET /search?q=alice</a> (SQLi)</li>
  <li><a href="/ping?host=127.0.0.1">GET /ping?host=127.0.0.1</a> (command injection)</li>
  <li>POST /login (username/password, brute-force target)</li>
  <li><a href="/health">GET /health</a></li>
</ul>
<form method="post" action="/login">
  <input name="username" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button type="submit">Login</button>
</form>
</body></html>
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def log_event(event, **fields):
    rec = {"ts": utc_now(), "event": event}
    rec.update(fields)
    line = json.dumps(rec, ensure_ascii=False)
    with _log_lock:
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as exc:
            print(f"log write failed: {exc}", file=sys.stderr, flush=True)
        print(line, flush=True)


def init_db():
    con = sqlite3.connect(DB_FILE)
    try:
        con.executescript(
            """
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            );
            INSERT INTO users (username, password, role) VALUES
                ('admin', 'admin123', 'admin'),
                ('alice', 'alice123', 'user'),
                ('bob', 'supersecret', 'user'),
                ('carol', 'spring2026', 'user');
            """
        )
        con.commit()
    finally:
        con.close()


class LabHandler(BaseHTTPRequestHandler):
    server_version = "LabApp/1.0"

    def log_message(self, fmt, *args):  # keep stdout clean; app.log is canonical
        return

    def _ip(self):
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _send(self, code, body, ctype):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        ip = self._ip()
        if path == "/":
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")
        elif path == "/health":
            self._json(200, {"status": "ok"})
        elif path == "/search":
            self._handle_search(params, ip)
        elif path == "/ping":
            self._handle_ping(params, ip)
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path != "/login":
            self._json(404, {"error": "not found"})
            return
        self._handle_login(self._ip())

    def _handle_search(self, params, ip):
        q = params.get("q", [""])[0]
        # Deliberately vulnerable: user input concatenated into SQL.
        sql = "SELECT id, username, role FROM users WHERE username LIKE '%" + q + "%'"
        log_event("search", src_ip=ip, q=q, sql=sql)
        try:
            con = sqlite3.connect(DB_FILE)
            try:
                rows = con.execute(sql).fetchall()
            finally:
                con.close()
        except sqlite3.Error as exc:
            log_event("sqli_error", src_ip=ip, q=q, sql=sql, error=str(exc))
            self._json(500, {"error": str(exc), "query": q, "sql": sql})
            return
        results = [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]
        self._json(200, {"query": q, "count": len(results), "results": results})

    def _handle_login(self, ip):
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            length = 0
        if length < 0 or length > 16384:
            self._json(413, {"error": "body too large"})
            return
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        username = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        con = sqlite3.connect(DB_FILE)
        try:
            row = con.execute(
                "SELECT id, username, role FROM users WHERE username = ? AND password = ?",
                (username, password),
            ).fetchone()
        finally:
            con.close()
        if row:
            log_event("login_ok", src_ip=ip, username=username, role=row[2])
            self._json(200, {"status": "ok", "user": row[1], "role": row[2]})
        else:
            log_event("login_failed", src_ip=ip, username=username)
            self._json(401, {"status": "invalid"})

    def _handle_ping(self, params, ip):
        host = params.get("host", [""])[0]
        if not host:
            self._json(400, {"error": "missing host parameter"})
            return
        # Deliberately vulnerable: untrusted input passed to the shell.
        cmd = "ping -c 1 -W 1 " + host
        log_event("cmd_exec", src_ip=ip, cmd=cmd)
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                executable="/bin/sh",
                capture_output=True,
                text=True,
                timeout=5,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            log_event("cmd_result", src_ip=ip, cmd=cmd, returncode=proc.returncode, output=out[:1000])
            self._json(200, {"cmd": cmd, "returncode": proc.returncode, "output": out[:4000]})
        except subprocess.TimeoutExpired as exc:
            log_event("cmd_timeout", src_ip=ip, cmd=cmd)
            out = ""
            if exc.stdout:
                out += exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode("utf-8", "replace")
            if exc.stderr:
                out += exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode("utf-8", "replace")
            self._json(200, {"cmd": cmd, "timeout": True, "output": out[:4000]})


def main():
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), LabHandler)
    server.daemon_threads = True
    log_event("app_start", host=HOST, port=PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
