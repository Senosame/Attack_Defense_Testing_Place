"""
AD-Lab Notes Service -- ban CO TINH CO LO HONG, chi dung cho lab phong thu.

Cac lo hong duoc danh dau VULN 1/2/3:
  VULN 1 (SQL injection)      : POST /login
  VULN 2 (Path traversal)     : GET  /download?file=...
  VULN 3 (Command injection)  : GET  /ping?host=...

KHONG trien khai ung dung nay ra Internet hoac moi truong that.
"""
import os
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
    # VULN 1: SQL injection -- ghep thang input nguoi dung vao cau SQL.
    # Vi du bypass: username = "admin' -- "  (password tuy y).
    query = (
        "SELECT username, role FROM users "
        f"WHERE username = '{username}' AND password = '{password}'"
    )
    row = conn.execute(query).fetchone()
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
    # OK: truy van tham so hoa (chuc nang binh thuong cua service).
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
    # VULN 2: path traversal -- noi thang input vao duong dan, khong chan '..'
    # hay duong dan tuyet doi. Vi du: ../flag (Docker: /app/flag).
    path = os.path.join(NOTES_DIR, name)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except OSError:
        return page("Download", "<h2>File not found</h2>"), 404
    return page("Download", f"<h2>{escape(name)}</h2><pre>{escape(content)}</pre>")


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN 3: command injection -- chay lenh qua shell voi input nguoi dung.
    # Linux/container: host = "127.0.0.1; cat /app/flag"
    # Windows local  : host = "127.0.0.1 & type C:\duong\dan\flag"
    if os.name == "nt":
        command = f"ping -n 1 -w 2000 {host}"
    else:
        command = f"ping -c 1 -W 2 {host}"
    try:
        proc = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=8,
        )
        output = (proc.stdout + proc.stderr).strip()
    except subprocess.TimeoutExpired:
        output = "ping: timeout"
    return page("Ping", f"<h2>Result for {escape(host)}</h2><pre>{escape(output)}</pre>")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
