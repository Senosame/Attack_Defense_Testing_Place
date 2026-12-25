# PATCH.md — 3 lỗ hổng và cách vá trong AD-Lab

Tài liệu này giải thích từng lỗ hổng trong `vuln-app/app.py` (bản cố tình lỗi), cách khai thác, cách vá trong `vuln-app/app_fixed.py`, và các lớp phòng thủ thêm trong Docker target `hardened`.

---

## Bảng tổng hợp

| # | Vị trí | Loại lỗi | Payload thử | Trạng thái sau khi vá |
|---|---|---|---|---|
| 1 | `POST /login` | SQL injection (auth bypass) | `username=admin' -- `, password bất kỳ | 401 `Invalid credentials` |
| 2 | `GET /download?file=` | Path traversal (arbitrary file read) | `file=../flag` (hoặc `file=/app/flag` trong Docker) | 400 `Invalid file name` |
| 3 | `GET /ping?host=` | Command injection | `host=127.0.0.1; cat /app/flag` (Windows local: `127.0.0.1 & type <path>` ) | 400 `Invalid host` |

Sau khi vá, checker vẫn phải **7/7 PASS** (chức năng bình thường không đổi).

---

## VULN 1 — SQL injection ở `POST /login`

### Code lỗi (`app.py`)

```python
username = request.form.get("username", "")
password = request.form.get("password", "")

# VULN 1: ghép thẳng input vào câu SQL
query = (
    "SELECT username, role FROM users "
    f"WHERE username = '{username}' AND password = '{password}'"
)
row = conn.execute(query).fetchone()
```

### Khai thác

```
username = admin' -- 
password = wrong
```

Câu SQL trở thành:

```sql
SELECT username, role FROM users WHERE username = 'admin' -- ' AND password = 'wrong'
```

`-- ` biến phần `AND password = 'wrong'` thành comment → trả về user `admin` → bypass đăng nhập.
Payload khác: `' OR 1=1 -- `, `admin'/*`.

> Lỗi này chủ yếu minh hoạ auth bypass. Trong lab, flag không nằm trong DB nên nó không trực tiếp đọc flag — nhưng trong A/D thật, auth bypass thường là bước đầu để vào chức năng admin/upload/... rồi dẫn tới RCE hoặc đọc flag.

### Code vá (`app_fixed.py`)

```python
# FIX 1: truy vấn tham số hoá -- input không bao giờ thành cú pháp SQL
row = conn.execute(
    "SELECT username, role FROM users WHERE username = ? AND password = ?",
    (username, password),
).fetchone()
```

- Input luôn được coi là **dữ liệu**, không phải câu lệnh.
- Checker vẫn PASS: `guest/guest`, `admin/S3cr3tAdm1n!` đăng nhập đúng; sai mật khẩu → 401.
- Với payload `admin' -- `: tìm user có username đúng bằng chuỗi `admin' -- ` → không có → 401.

---

## VULN 2 — Path traversal ở `GET /download?file=`

### Code lỗi (`app.py`)

```python
name = request.args.get("file", "welcome.txt")
# VULN 2: nối thẳng input vào đường dẫn, không chặn '..' hay đường dẫn tuyệt đối
path = os.path.join(NOTES_DIR, name)
with open(path, "r", ...) as fh:
    content = fh.read()
```

`NOTES_DIR = /app/notes` (Docker) hoặc `<ad-lab>/vuln-app/notes` (local).

### Khai thác

| Môi trường | Payload | Đường dẫn thực tế |
|---|---|---|
| Docker/Linux | `file=../flag` | `/app/notes/../flag` → `/app/flag` |
| Docker/Linux | `file=/app/flag` | `os.path.join` bỏ base khi gặp đường dẫn tuyệt đối → `/app/flag` |
| Local (mọi HĐH) | `file=../flag` | `<ad-lab>/vuln-app/notes/../flag` → `vuln-app/flag` |

Nguyên nhân: `os.path.join` không chuẩn hoá `..`; `open()` mới là nơi `..` được hệ điều hành phân giải. Ngoài ra `os.path.join(base, "/abs/path")` trả về luôn `/abs/path`.

### Code vá (`app_fixed.py`)

```python
name = request.args.get("file", "welcome.txt")

# FIX 2: chỉ chấp nhận tên file phẳng nằm trong NOTES_DIR
if name != os.path.basename(name) or name in ("", ".", ".."):
    return page("Download", "<h2>Invalid file name</h2>"), 400

path = os.path.join(NOTES_DIR, name)
notes_root = os.path.realpath(NOTES_DIR)
real_path = os.path.realpath(path)
if os.path.commonpath([notes_root, real_path]) != notes_root or not os.path.isfile(real_path):
    return page("Download", "<h2>File not found</h2>"), 404
```

Các lớp kiểm tra:
1. `name == os.path.basename(name)` → chặn mọi `/`, `\`, `..` trong tên; `file=/app/flag`, `file=../flag`, `file=..%2fflag` (Flask tự decode query) đều bị 400.
2. `os.path.realpath` + `os.path.commonpath` → chặn cả **symlink** trong `notes/` trỏ ra ngoài thư mục notes.
3. `os.path.isfile` → chặn đọc thư mục/thiết bị.
4. (Tuỳ chọn) whitelist extension `.txt` nếu service chỉ phục vụ file text.

### Phòng thủ nhiều lớp (defense in depth)

Ngoài việc vá code, Docker target `hardened` còn:
- chạy service bằng user **`app` (non-root)**;
- flag `root:root` quyền **`600`** (`-r--------`).

→ Dù còn một lỗ đọc file khác, process `app` cũng **không đọc được** `/app/flag` (Permission denied). Còn ở bản `vuln` (baseline), service chạy root và flag `644` nên lỗ này đủ để lấy flag.

---

## VULN 3 — Command injection ở `GET /ping?host=`

### Code lỗi (`app.py`)

```python
host = request.args.get("host", "127.0.0.1")
# VULN 3: chạy lệnh qua shell với input người dùng
if os.name == "nt":
    command = f"ping -n 1 -w 2000 {host}"
else:
    command = f"ping -c 1 -W 2 {host}"
proc = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=8)
```

### Khai thác

- Linux / Docker:
  ```
  host = 127.0.0.1; cat /app/flag
  host = 127.0.0.1 && cat /app/flag
  host = $(cat /app/flag)
  ```
- Windows local (chạy qua `cmd.exe`):
  ```
  host = 127.0.0.1 & type "C:\duong\dan\ad-lab\vuln-app\flag"
  ```

Vì `shell=True`, các ký tự `;`, `&&`, `|`, `&`, `$()`, backtick... được shell thực thi. Output của `cat`/`type` được trả về trong response (và cả trong log).

### Code vá (`app_fixed.py`)

```python
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$")

host = request.args.get("host", "127.0.0.1").strip()

# FIX 3: whitelist host + subprocess KHÔNG dùng shell (mảng tham số)
if not HOST_RE.fullmatch(host):
    return page("Ping", "<h2>Invalid host</h2>"), 400

if os.name == "nt":
    cmd = ["ping", "-n", "1", "-w", "2000", host]
else:
    cmd = ["ping", "-c", "1", "-W", "2", host]

proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, timeout=8)
```

Hai lớp bảo vệ:
1. **Whitelist** hostname/IPv4 đơn giản: không khoảng trắng, không `; & | $ ( ) \` ' "`, không bắt đầu bằng `-` (tránh argument injection kiểu `-f`).
2. **`shell=False` với mảng tham số**: không có shell nào diễn giải ký tự đặc biệt, kể cả khi validate bị lọt.
3. Giữ `timeout=8` để tránh treo service (DoS nhẹ).

> Lưu ý: nếu endpoint thật sự cần chạy lệnh phức tạp, đừng cố "lọc ký tự xấu" — hãy gọi trực tiếp chương trình với mảng tham số (`shell=False`) và validate đầu vào theo whitelist.

---

## Lớp hardening trong Dockerfile (target `hardened`)

```dockerfile
FROM base AS hardened
COPY app_fixed.py ./app.py
COPY flag ./flag
RUN adduser -D -H -s /sbin/nologin app \
 && chown root:root /app/flag \
 && chmod 0600 /app/flag
USER app
EXPOSE 5000
CMD ["python", "app.py"]
```

| Lớp | Target `vuln` (baseline) | Target `hardened` |
|---|---|---|
| Code | `app.py` (3 lỗ) | `app_fixed.py` (đã vá) |
| User chạy service | `root` | `app` (uid 100, non-root) |
| Quyền file flag (`/app/flag`) | `644 root:root` (đọc được) | `600 root:root` (`-r--------`, app không đọc được) |
| Thư mục `/app` | root sở hữu, app chạy root | root sở hữu (app không sửa được code) |
| Checker | 7/7 PASS | 7/7 PASS |
| Attack lấy flag | Có | Không |

→ Phòng thủ đúng chuẩn: **vá gốc rễ (code) + giảm quyền (non-root) + bảo vệ secret (flag 600) + giữ service đúng chức năng (checker PASS)**.

---

## Ghi chú thêm khi tự vá

- Giữ nguyên định dạng response/path/method để checker không FAIL (ví dụ đừng đổi `/download?file=welcome.txt` hay nội dung "Welcome to the lab").
- Sau khi sửa `app.py`:
  - Local: chạy lại `local_lab.py` hoặc server + `attack.py` + `checker.py`.
  - Docker: `docker compose up -d --build vuln`; muốn bản hardened: `docker compose --profile hardened up -d --build vuln-hardened`.
- Vá xong nhớ **backup snapshot** (`bash scripts/backup.sh`) trước khi tiếp tục tinh chỉnh.
- Thử thêm các payload biến thể để chắc chắn không còn đường vòng:
  - SQLi: `' OR 1=1 -- `, `admin'/*`, `" OR ""="`
  - Traversal: `....//flag`, `..%2fflag`, `..\\flag`, `file=/app/flag`, symlink trong `notes/`
  - Command injection: `; id`, `| id`, `&& cat /app/flag`, `$(cat /app/flag)`, `` `cat /app/flag` ``, `127.0.0.1 -f` (argument injection)
- Nếu log ghi payload (Flask access log có query string của GET), hãy dùng log đó làm tín hiệu phát hiện tấn công — xem phần giám sát trong `README.md`.
