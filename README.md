# AD-Lab — Lab phòng thủ Attack-Defense (tự dựng)

Lab nhỏ mô phỏng một service trong A/D CTF: **AD-Lab Notes Service** (Flask) **cố tình** có 3 lỗ hổng (SQLi ở login, path traversal ở download, command injection ở ping) và 1 file flag giả `FLAG{local_lab_fake_flag_1337}`.

Bạn luyện đúng vòng lặp phòng thủ: **tấn công thử → vá → checker vẫn PASS → phát hiện qua log/file → hardening (non-root + quyền flag)**.

> ⚠️ Cảnh báo: `vuln-app/app.py` được viết để **không an toàn có chủ đích**, flag là giả. Chỉ chạy trong lab của riêng bạn, đừng bind ra Internet / đừng dùng code này cho môi trường thật.

---

## Chạy ngay, KHÔNG cần VM/Docker (Windows)

Máy hiện tại đã tắt Hyper-V nên Docker Desktop không khởi động được. Lab có sẵn **chế độ local** chỉ cần Python + Flask (`.venv` đã được tạo sẵn trong `ad-lab/.venv`):

```powershell
cd ad-lab
.venv\Scripts\python.exe scripts\local_lab.py
```

Hoặc double-click **`run_local.bat`**.

Script tự chạy 2 phần:

| Phần | App | Cổng | Checker | Kết quả attack |
|---|---|---|---|---|
| 1. BASELINE | `vuln-app/app.py` (cố tình lỗi) | 5000 | 7/7 PASS | Lấy được flag qua path traversal + command injection; SQLi bypass login admin |
| 2. HARDENED | `vuln-app/app_fixed.py` (đã vá) | 5001 | 7/7 PASS | Không lấy được flag (bị chặn 400/401) |

Kỳ vọng cuối cùng: 2 dòng `[OK]`, exit code 0.

### Chạy tay từng phần (local)

**Terminal 1 — server bản lỗi:**

```powershell
.venv\Scripts\python.exe vuln-app\app.py
```

**Terminal 2 — checker & attack:**

```powershell
.venv\Scripts\python.exe scripts\checker.py
.venv\Scripts\python.exe scripts\attack.py
```

**Bản đã vá ở cổng 5001:**

```powershell
# Terminal 1
$env:PORT="5001"; .venv\Scripts\python.exe vuln-app\app_fixed.py

# Terminal 2
$env:TARGET="http://127.0.0.1:5001"; .venv\Scripts\python.exe scripts\checker.py
$env:TARGET="http://127.0.0.1:5001"; .venv\Scripts\python.exe scripts\attack.py
```

`attack.py` in ra `no flag leaked` và exit code 1 = đúng kỳ vọng (service đã được bảo vệ).

**Nếu xóa `.venv` hoặc mang lab sang máy khác:**

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r vuln-app\requirements.txt
```

> **Giới hạn chế độ local:** chỉ kiểm tra được lớp **code** (vá + giữ checker PASS). Không mô phỏng được lớp Linux **non-root + flag chmod 600** — muốn học lớp đó cần Docker hoặc VM Linux (xem Chế độ B).

---

## Cấu trúc thư mục

```
ad-lab/
├── README.md                  # file này
├── run_local.bat              # chạy demo local trên Windows (double-click)
├── docker-compose.yml         # Chế độ B: vuln (:5000) + vuln-hardened (:5001) + attacker
├── docs/
│   ├── PATCH.md               # giải thích 3 lỗ hổng + code vá chi tiết
│   └── CHECKLIST.md           # checklist phòng thủ A/D đầy đủ (vá, auditd, SSH, quét IP...)
├── vuln-app/
│   ├── app.py                 # service CỐ TÌNH có lỗ hổng (VULN 1/2/3)
│   ├── app_fixed.py           # service ĐÃ VÁ (dùng cho target hardened)
│   ├── Dockerfile             # multi-stage: target 'vuln' và 'hardened'
│   ├── requirements.txt
│   ├── flag                   # FLAG GIẢ: FLAG{local_lab_fake_flag_1337}
│   └── notes/                 # welcome.txt, defense-101.txt
├── attacker/
│   └── Dockerfile             # alpine + bash curl python3 nmap jq (container tấn công)
├── scripts/
│   ├── local_lab.py           # demo local (không cần Docker/VM)
│   ├── checker.py             # checker giả lập scorer (stdlib, chạy mọi nền tảng)
│   ├── attack.py              # attack (stdlib, chạy Windows/Linux/Docker)
│   ├── attack.sh              # attack cho Linux/Docker (bash + curl)
│   ├── watchdog.sh            # kiểm tra HTTP + docker restart (host/VM Linux)
│   ├── backup.sh / restore.sh # snapshot & khôi phục source/config
│   ├── filewatch.sh           # giám sát file bằng inotifywait
│   └── auditd.rules           # rule auditd mẫu (Linux host/VM)
└── .venv/                     # Python venv đã cài Flask (cho chế độ local)
```

---

## 3 lỗ hổng của service (chi tiết vá: `docs/PATCH.md`)

| # | Endpoint | Lỗi | Payload khai thác | Ngăn bằng |
|---|---|---|---|---|
| VULN 1 | `POST /login` | SQL injection (ghép chuỗi) | `username=admin' -- ` | Truy vấn tham số hoá `?` |
| VULN 2 | `GET /download?file=` | Path traversal (đọc file tuỳ ý) | `file=../flag` (Docker: `/app/flag`) | `basename` + kiểm tra `realpath`; flag 600 root + app non-root |
| VULN 3 | `GET /ping?host=` | Command injection (`shell=True`) | Linux: `127.0.0.1; cat /app/flag` — Windows local: `127.0.0.1 & type <đường-dẫn-flag>` | Whitelist host + `shell=False`; flag 600 root + app non-root |

---

## Chế độ B — Docker / Linux (khi bật lại virtualization hoặc dùng VM Ubuntu)

Yêu cầu: Docker Engine + Compose v2 (Docker Desktop trên Windows cần WSL2/Virtual Machine Platform hoặc Hyper-V đang bật). Chạy trong thư mục `ad-lab/`.

### B1. Dựng service bản lỗi + attacker

```powershell
docker compose up -d --build
docker compose ps
```

Kỳ vọng: `ad-vuln` `Up ... (healthy)`, `ad-attacker` `Up`. Thử nhanh: `curl.exe -s http://localhost:5000/`.

### B2. Chạy checker + attack

```powershell
docker compose exec -e TARGET=http://vuln:5000 attacker python3 /lab/checker.py
docker compose exec -e TARGET=http://vuln:5000 attacker bash /lab/attack.sh
```

- Checker: `7/7 PASS`.
- Attack: thấy flag bị lộ qua cả path traversal và command injection, SQLi bypass login admin → `service is VULNERABLE`.

(Có thể dùng `python3 /lab/attack.py` thay `bash /lab/attack.sh`.)

### B3. Phát hiện tấn công

**Cách 1 — inotifywait (chạy được cả trên Docker Desktop):**

```powershell
# Terminal 2: bật giám sát file flag
docker compose exec vuln inotifywait -m -e access,open,attrib /app/flag
```

Terminal 1 chạy lại attack ở B2 → Terminal 2 hiện các dòng `/app/flag ACCESS` (có request đọc flag). Xem thêm file khác: `docker compose exec vuln inotifywait -m -r -e access,open,attrib /app`.

**Cách 2 — log service:**

```powershell
docker compose logs -f vuln
```

Thấy request đáng ngờ: `GET /download?file=../flag`, `GET /ping?host=...`.

**Cách 3 — auditd (chỉ có trên Linux host/VM, không có trong Docker Desktop Windows):** xem `scripts/auditd.rules`, mount flag từ host nếu muốn watch đường dẫn cố định, rồi `sudo augenrules --load`, `sudo ausearch -k flag_access -i`.

### B4. Bật bản đã vá (hardened) và so sánh

```powershell
docker compose --profile hardened up -d --build
docker compose --profile hardened ps
```

Kiểm tra bản hardened (cổng host `5001`):

```powershell
# Checker vẫn phải PASS hết
docker compose exec -e TARGET=http://vuln-hardened:5000 attacker python3 /lab/checker.py

# Attack phải KHÔNG lấy được flag (login bypass 401, traversal 400, command injection 400)
docker compose exec -e TARGET=http://vuln-hardened:5000 attacker bash /lab/attack.sh

# Kiểm tra lớp phòng thủ Linux: non-root + flag 600 root
docker compose exec vuln-hardened id
docker compose exec vuln-hardened ls -l /app/flag
docker compose exec vuln-hardened cat /app/flag
```

Kỳ vọng: `id` là `uid=100(app)...`; `ls -l /app/flag` là `-r-------- 1 root root`; `cat /app/flag` báo `Permission denied`.
So sánh bản lỗi: `docker compose exec vuln id` (root), `docker compose exec vuln ls -l /app/flag` (`-rw-r--r-- root root`).

### B5. Tự vá lấy (bài tập chính)

1. Sửa `vuln-app/app.py` theo hướng dẫn `docs/PATCH.md` (hoặc so với `app_fixed.py`).
2. Rebuild **chỉ** service vuln: `docker compose up -d --build vuln` (bản hardened: `docker compose --profile hardened up -d --build vuln-hardened`).
3. Chạy lại checker (phải vẫn 7/7 PASS) + attack (không còn flag).
4. Thử phá lại bằng payload biến thể: `username=' OR 1=1 -- `, `file=/app/flag`, `host=127.0.0.1 && cat /app/flag`, `host=$(cat /app/flag)`...

### B6. Dọn dẹp

```powershell
docker compose --profile hardened down
docker compose down --remove-orphans
# Xóa image nếu muốn (tùy chọn):
docker image rm adlab/vuln:latest adlab/vuln:hardened adlab/attacker:latest
```

---

## Chế độ C — Mô phỏng 2 VM (tuỳ chọn)

Phù hợp khi muốn giống thi thật: service ở VM1, kẻ tấn công ở VM2.

1. **VM1 (service)** — Ubuntu Server, IP `192.168.56.10`: copy thư mục `ad-lab`, chạy `docker compose up -d --build` (hoặc chạy trực tiếp bằng Python). Mở firewall cổng 5000: `sudo ufw allow 5000/tcp`.
2. **VM2 (attacker)** — Kali/Ubuntu, IP `192.168.56.20`: copy `scripts/checker.py` + `scripts/attack.py` (hoặc cả `scripts/`), rồi:
   ```bash
   TARGET=http://192.168.56.10:5000 python3 checker.py
   TARGET=http://192.168.56.10:5000 python3 attack.py
   ```
   Nếu VM1 chạy Docker: mặc định `attack.py` dùng `/app/flag` nên không cần cấu hình gì. Nếu VM1 chạy trực tiếp bằng Python (không Docker): đặt thêm `ADLAB_LINUX_FLAG_PATH=/home/<user>/ad-lab/vuln-app/flag` khi chạy `attack.py`.
3. Quan sát trên VM1: `docker compose logs -f vuln`, `inotifywait`, `ss -tnp`, `tcpdump -nn -i any port 5000`.

---

## Giám sát, watchdog, backup/restore, auditd

| Việc | Cách làm |
|---|---|
| Service tự sống lại khi crash | `docker-compose.yml` đã đặt `restart: unless-stopped` (hoặc dùng `scripts/watchdog.sh` cho trường hợp treo) |
| Watchdog (host/VM Linux có Docker CLI) | `bash scripts/watchdog.sh` — mặc định check `http://localhost:5000/`, container `ad-vuln`. Bản hardened: `TARGET=http://localhost:5001/ CONTAINER=ad-vuln-hardened bash scripts/watchdog.sh` |
| Backup source/config | `bash scripts/backup.sh` → tạo `backups/adlab-snapshot-<time>.tar.gz` (chạy được trong Git Bash / WSL / Linux) |
| Restore | `bash scripts/restore.sh` (tự lấy snapshot mới nhất) hoặc `bash scripts/restore.sh backups/<file>.tar.gz`; sau đó rebuild lại service |
| Giám sát file (fallback) | `docker compose exec vuln inotifywait -m -e access,open,attrib /app/flag` hoặc `scripts/filewatch.sh` |
| auditd (Linux host/VM) | Copy `scripts/auditd.rules` → `/etc/audit/rules.d/adlab.rules`, sửa đường dẫn, `sudo augenrules --load`, `sudo ausearch -k flag_access -i` |

---

## Lộ trình luyện tập gợi ý

1. Chạy local demo (`run_local.bat`) → xác nhận baseline lỗi: checker PASS nhưng attack lấy được flag.
2. Đọc `docs/PATCH.md`, tự vá **từng lỗ một** trong `app.py` và chạy lại `attack.py` sau mỗi lần vá:
   - Vá SQLi → login bypass hết nhưng path traversal + command injection vẫn lấy flag.
   - Vá path traversal → command injection vẫn lấy flag.
   - Vá command injection → không còn flag; checker vẫn 7/7 PASS.
3. Chuyển sang Docker/Linux (khi bật virtualization hoặc VM): thử thêm lớp **non-root + flag 600**, `inotifywait`/auditd, watchdog, backup/restore.
4. Thử payload biến thể và kiểm tra log/alert có bắt được không.

---

## Troubleshooting

- **Docker Desktop lỗi `failed to connect` / `virtualization is not enabled`**: Hyper-V/WSL2 đang tắt → dùng Chế độ A (local) hoặc bật lại `Virtual Machine Platform`/Hyper-V (cần reboot) hay dùng VM Linux.
- **PowerShell: `curl` là alias của `Invoke-WebRequest`** → dùng `curl.exe` hoặc chạy `curl` bên trong container attacker.
- **Port 5000/5001 bị chiếm** (local hay Docker): đổi cổng trong `docker-compose.yml` (phần `ports`) hoặc đặt `$env:PORT="5002"` khi chạy local.
- **Lỗi `\r` / `$'\r': command not found` khi chạy `.sh`**: file bị lưu CRLF → chuyển về LF (VS Code: chọn `LF` ở góc dưới phải rồi lưu lại).
- **Console Windows không in được tiếng Việt**: các script Python đã tự chuyển stdout sang UTF-8; nếu vẫn lỗi, chạy `$env:PYTHONIOENCODING="utf-8"` trước.
- **Build Docker lỗi mạng/pip**: lần build đầu cần Internet để pull base image và pip install.
- **Checker báo `FAIL` ở `/ping?host=127.0.0.1` (Docker/Linux)**: kiểm tra container có ping được không (`docker compose exec vuln ping -c 1 127.0.0.1`); compose đã set `net.ipv4.ping_group_range` để user non-root ping được.

---

## Lab khác trong repo: Blue-Team Detection Lab (`blue-team-lab/`)

Thư mục `blue-team-lab/` là một lab Docker độc lập (chỉ cần `docker` CLI, không cần `docker compose`) tập trung vào **thu thập log & phát hiện tấn công**:

- Dịch vụ web cố tình có lỗ hổng: SQL injection (`/search`), brute force (`/login`), command injection (`/ping`).
- Thu log: nginx access log (JSON), application log (JSON), exec log kiểu auditd (ftrace sensor vì kernel lab tắt audit), log phiên reverse shell.
- Detector tự viết bằng Python (không phụ thuộc ngoài): phát hiện `SQLI_ATTEMPT`, `SQLI_ERROR`, `BRUTE_FORCE`, `BRUTE_FORCE_SUCCESS`, `COMMAND_INJECTION`, `REVERSE_SHELL`, `SUSPICIOUS_EXEC`.
- Chạy nhanh:

```bash
cd blue-team-lab
./lab.sh up
./lab.sh demo
./lab.sh down
```

Chi tiết kiến trúc, rule phát hiện, ánh xạ MITRE ATT&CK và bài tập mở rộng: xem [`blue-team-lab/README.md`](blue-team-lab/README.md).
