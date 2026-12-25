"""
AD-Lab Notes Service -- ban DA VA (dung cho Docker target 'hardened').

So sanh voi app.py se thay 3 thay doi:
  FIX 1: SQLi            -> truy van tham so hoa (?)
  FIX 2: Path traversal  -> bo moi thanh phan duong dan + kiem tra realpath
  FIX 3: Command inj.    -> whitelist host + subprocess KHONG dung shell
"""
import os
import re
import sqlite3
import subprocess

from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NOTES_DIR = os.path.join(BASE_DIR, "notes")
PORT = int(os.environ.get("PORT", "5000"))

SEED_USERS = [
    ("admin", "S3cr3tAdm1n!", "admin"),
    ("guest", "guest", "user"),
]
SEED_NOTES = [
    ("hello-world", "hello world from the lab"),
    ("defense-101", "Patch first, then monitor."),
]

# Chi cho phep hostname/IPv4 don gian: khong space, khong ';', khong '|', khong '$'...
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")


def get_db():
    """DB in-memory, seed lai moi lan goi cho don gian."""
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "username TEXT NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE notes ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT NOT NULL)"
    )
    cur.executemany(
        "INSERT INTO users (username, password, role) VALUES (?, ?, ?)", SEED_USERS
    )
    cur.executemany(
        "INSERT INTO notes (title, body) VALUES (?, ?)", SEED_NOTES
    )
    conn.commit()
    return conn


def page(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>AD-Lab Notes Service - {escape(title)}</title></head>
<body>
<h1>AD-Lab Notes Service</h1>
<nav>
  <a href="/">Home</a> |
  <a href="/login">Login</a> |
  <a href="/search?q=hello">Search</a> |
  <a href="/download?file=welcome.txt">Download</a> |
  <a href="/ping?host=127.0.0.1">Ping</a>
</nav>
<hr>
{body}
</body>
</html>"""


@app.get("/")
def index():
    return page("Home", "<h2>Home</h2><p>AD-Lab Notes Service is running.</p>")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page("Login", """
<h2>Login</h2>
<form method="post" action="/login">
  <input name="username" placeholder="username" autocomplete="off">
  <input name="password" type="password" placeholder="password" autocomplete="off">
  <button type="submit">Login</button>
</form>""")

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = get_db()
    # FIX 1: truy van tham so hoa -- input khong bao gio thanh cu phap SQL.
    row = conn.execute(
        "SELECT username, role FROM users WHERE username = ? AND password = ?",
        (username, password),
    ).fetchone()
    conn.close()

    if row:
        return page(
            "Login",
            f"<h2>Welcome {escape(row[0])}</h2><p>role: {escape(row[1])}</p>",
        )
    return page("Login", "<h2>Invalid credentials</h2>"), 401


@app.get("/search")
def search():
    q = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute(
        "SELECT title, body FROM notes WHERE title LIKE ? OR body LIKE ?",
        (f"%{q}%", f"%{q}%"),
    ).fetchall()
    conn.close()
    if rows:
        items = "".join(
            f"<li><b>{escape(title)}</b>: {escape(body)}</li>" for title, body in rows
        )
    else:
        items = "<li>No results</li>"
    return page("Search", f"<h2>Search results for {escape(q)}</h2><ul>{items}</ul>")


@app.get("/download")
def download():
    name = request.args.get("file", "welcome.txt")

    # FIX 2: chi chap nhan ten file phang nam trong NOTES_DIR.
    if name != os.path.basename(name) or name in ("", ".", ".."):
        return page("Download", "<h2>Invalid file name</h2>"), 400

    path = os.path.join(NOTES_DIR, name)
    notes_root = os.path.realpath(NOTES_DIR)
    real_path = os.path.realpath(path)
    if os.path.commonpath([notes_root, real_path]) != notes_root or not os.path.isfile(real_path):
        return page("Download", "<h2>File not found</h2>"), 404

    try:
        with open(real_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except OSError:
        return page("Download", "<h2>File not found</h2>"), 404
    return page("Download", f"<h2>{escape(name)}</h2><pre>{escape(content)}</pre>")


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1").strip()

    # FIX 3: whitelist host + subprocess KHONG dung shell (mang tham so).
    if not HOST_RE.fullmatch(host):
        return page("Ping", "<h2>Invalid host</h2>"), 400

    if os.name == "nt":
        cmd = ["ping", "-n", "1", "-w", "2000", host]
    else:
        cmd = ["ping", "-c", "1", "-W", "2", host]

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
        output = (proc.stdout + proc.stderr).strip()
    except subprocess.TimeoutExpired:
        output = "ping: timeout"
    except OSError as exc:
        output = f"ping error: {exc}"
    return page("Ping", f"<h2>Result for {escape(host)}</h2><pre>{escape(output)}</pre>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
