# Checklist phòng thủ Attack-Defense CTF (A/D)

> Tài liệu tổng hợp: phòng thủ sau khi vá lỗ hổng + start service, giám sát bằng auditd, dùng tool qua SSH và quét IP.

---

## 1. Nguyên tắc ưu tiên

- **Uptime/SLA là trên hết**: service chết là mất điểm cả phòng thủ lẫn tấn công, checker fail liên tục.
- **Điểm phòng thủ = flag không bị lộ + service vẫn đúng chức năng**.
- **Đừng patch bừa**: mỗi thay đổi phải test với checker format trước khi deploy (giữ đúng port, đúng response, đúng path).
- Vá được các lỗ rõ ràng (RCE, SQLi, path traversal, auth bypass, deserialization) là đã thắng 70–80%.

---

## 2. Checklist ngay sau khi vá lỗ hổng và start service

- [ ] **Bước 0 — Verify**
  - [ ] Chạy lại đúng request checker dùng (port, path, format response, status code).
  - [ ] So sánh output với trước khi vá.
  - [ ] Xem log service: không crash, không đổi port, không đổi user chạy.
  - [ ] **Snapshot/backup ngay trạng thái đã vá**: source, config, DB, binary → để rollback.
- [ ] **Bước 1 — Khóa quyền truy cập flag**
  ```bash
  chown <service_user>:<service_user> /path/to/flag
  chmod 600 /path/to/flag
  sudo -u www-data cat /path/to/flag   # phải fail nếu service chạy user khác
  ```
  - [ ] Flag nằm ngoài webroot.
  - [ ] Service chạy **non-root**.
  - [ ] Kiểm tra path traversal, symlink, `/proc/self/root`, file backup (`.bak`, `.git`).
- [ ] **Bước 2 — Chặn bề mặt tấn công mạng**
  - [ ] Firewall chỉ mở port service + port checker cần.
  - [ ] Cân nhắc chặn outbound không cần (đừng chặn nếu cần gọi BTC/scorer).
  - [ ] Web: rate limit Nginx, `fail2ban`; ModSecurity CRS sau khi test kỹ.
  - [ ] SSH: key-only, tắt password/root login.
- [ ] **Bước 3 — Bật giám sát**
  - [ ] `auditd` theo dõi đọc flag + thực thi lệnh.
  - [ ] File integrity: `inotifywait` / `AIDE` / `Tripwire` / `osquery`.
  - [ ] Log ghi ra chỗ attacker không xóa được (ship ra ngoài container/VM).
  - [ ] Watchdog: kiểm tra process sống + port mở + request mẫu OK, tự restart.
  - [ ] Canary/fake flag để phát hiện sớm attacker (nếu luật cho phép).
- [ ] **Bước 4 — Tự tấn công lại chính mình**
  - [ ] Thử lại lỗ hổng cũ xem đã chặn chưa.
  - [ ] Thử đọc flag bằng user khác, path traversal, command injection, auth bypass.
  - [ ] Thử `kill` service để chắc watchdog tự bật lại đúng cách.
- [ ] **Bước 5 — Chuẩn bị kịch bản ứng cứu**
  - [ ] Script restore từ snapshot.
  - [ ] Danh sách lệnh cô lập: `iptables -I INPUT -s <ip> -j DROP`, kill process lạ, xóa cron/authorized_keys lạ.
  - [ ] Biết trước BTC có cho rotate flag không và quy trình xin rotate.
- [ ] **Bước 6 — Trực chiến**
  - [ ] Theo dõi log realtime (tail log / Wazuh dashboard).
  - [ ] Để ý: request lạ, đọc flag, process lạ, file mới `/tmp`, cron mới, login SSH lạ.
  - [ ] Khi bất thường: xác định IP/vector → chặn → kiểm tra flag → nếu nghi lộ thì rotate + restore + vá lại.

---

## 3. auditd — cài đặt và cấu hình

### Cài đặt

```bash
which auditctl || echo "chưa có"

# Debian/Ubuntu/Kali
sudo apt update && sudo apt install -y auditd audispd-plugins

# RHEL/CentOS/Rocky
sudo yum install -y audit audit-libs

sudo systemctl enable --now auditd
sudo systemctl status auditd
```

Lưu ý:
- Phải chạy bằng **root** (`sudo`).
- Kernel cần `CONFIG_AUDIT` (kiểm tra `grep CONFIG_AUDIT /boot/config-$(uname -r)`).
- **Chạy trong Docker/container**: auditd phải bật trên **host**, không phải trong container. Rule theo đường dẫn host (vd volume `/var/lib/docker/volumes/.../flag`).

### Rule theo dõi

```bash
auditctl -w /path/to/flag -p rwa -k flag_access
auditctl -a always,exit -F arch=b64 -S execve -k exec
```

Rule `auditctl` mất khi reboot → lưu file để tự nạp:

```bash
# /etc/audit/rules.d/flag.rules
-w /duong/dan/that/toi/flag -p rwa -k flag_access
-a always,exit -F arch=b64 -S execve -k exec
```

```bash
sudo augenrules --load
sudo auditctl -l                  # xem rule đã nạp
sudo ausearch -k flag_access -i   # xem ai vừa đọc flag
```

### Không cài được auditd (container, thiếu quyền)

```bash
# Theo dõi truy cập file
inotifywait -m -e access,open,attrib /duong/dan/toi/flag

# Hoặc dùng stat atime / osquery
```

---

## 4. Monitoring & phát hiện tấn công

Mục tiêu: biết ngay khi flag bị đọc, file bị sửa, process lạ, hoặc attacker vào được.

- `auditd`: theo dõi file flag, `execve`, ghi file, đổi quyền.
- **File integrity**: `AIDE`, `Tripwire`, `inotifywait -m`, `osquery`.
- **Logs**: Nginx access/error, app log; centralize; `fail2ban` đọc log tự chặn IP xấu.
- **IDS/NSM**: `Suricata`, `Zeek`, `tcpdump`.
- **Host/container**: `Wazuh`/`OSSEC`, `Falco`.
- **Tiến trình**: `pspy`, `htop`, kiểm tra `cron`, systemd unit lạ, file mới trong `/tmp`, `/dev/shm`.
- **Watchdog**: script kiểm tra service alive + response checker mẫu, tự restart nếu chết.

---

## 5. Khi bị đánh / nghi mất flag

1. Xác định thời điểm + vector: access log, auditd, process, file thay đổi.
2. Cô lập nhanh: kill process lạ, chặn IP attacker bằng iptables, tắt shell/cron lạ.
3. Khôi phục từ snapshot sạch / backup source-config, rồi vá lại lỗ hổng trước khi bật lại.
4. Nếu BTC cho rotate flag → xoay ngay; đổi mật khẩu/key nếu lộ.
5. Ghi lại IoC để chặn round sau; kiểm tra backdoor (cron, authorized_keys, service mới).

---

## 6. Dùng tool qua SSH

### SSH cơ bản

```bash
# Login thường (có key)
ssh -i ~/.ssh/id_rsa -p 2222 user@10.x.x.x

# Chạy 1 lệnh rồi thoát (không cần vào shell)
ssh -i key -p 2222 user@10.x.x.x "ss -tnp"
ssh -i key user@ip "grep 'Failed password' /var/log/auth.log | tail -50"

# Chạy script local trên remote
ssh user@ip 'bash -s' < local_script.sh

# Copy tool/script lên máy service
scp -i key -P 2222 ./scan.py user@ip:/tmp/
scp -r ./tools/ user@ip:/tmp/tools/

# Kéo log về máy mình
scp user@ip:/var/log/nginx/access.log ./access.log
```

`~/.ssh/config` cho gọn:

```bash
Host svc
    HostName 10.x.x.x
    Port 2222
    User ctf
    IdentityFile ~/.ssh/id_rsa
# dùng: ssh svc "ss -tnp"
```

Mẹo:
- `tmux`/`screen` trên remote để chạy tool lâu, khỏi mất khi rớt SSH.
- `ssh -o StrictHostKeyChecking=no` khi máy đổi host key liên tục.
- Key phải `chmod 600 id_rsa`.
- `ssh -t user@ip "sudo ..."` để có TTY cho sudo.

### Cài tool trên máy service qua SSH

Máy có internet/apt:
```bash
ssh user@ip "sudo apt update && sudo apt install -y auditd fail2ban nmap tcpdump"
```

Không có mạng — 3 cách:

```bash
# Cách 1: tải gói ở local rồi scp sang, cài offline
apt-get download nmap auditd fail2ban
scp *.deb user@ip:/tmp/
ssh user@ip "sudo dpkg -i /tmp/*.deb || sudo apt-get -f install"

# Cách 2: copy binary tĩnh (nmap static, busybox, ...)
scp nmap-static user@ip:/tmp/
ssh user@ip "chmod +x /tmp/nmap-static && /tmp/nmap-static -Pn ..."

# Cách 3: dùng tool sẵn có / python
ssh user@ip "python3 --version"
```

Lưu ý binary: cùng kiến trúc (x86_64 vs arm), cùng thư viện; binary static chạy được hầu hết môi trường.

### Bật phòng thủ trên máy service qua SSH

```bash
# Bật auditd + rule theo dõi flag
ssh -t user@ip "sudo auditctl -w /path/to/flag -p rwa -k flag_access"
ssh -t user@ip "sudo auditctl -l"

# Bật fail2ban
ssh -t user@ip "sudo systemctl enable --now fail2ban && sudo fail2ban-client status sshd"

# Theo dõi log realtime (Ctrl+C để thoát)
ssh user@ip "tail -f /var/log/nginx/access.log"
ssh user@ip "sudo ausearch -k flag_access -i --start recent"
```

---

## 7. Quét / thu thập IP qua SSH

### Bước 1 — IP đang kết nối tới service

```bash
sudo ss -tnp

# Chỉ kết nối đã thiết lập tới port service (vd 80)
sudo ss -tnp state established '( sport = :80 )'

# Lọc IP client duy nhất
sudo ss -tn state established '( sport = :80 )' | awk 'NR>1{split($4,a,":"); print a[1]}' | sort | uniq -c | sort -rn
```
(`netstat -tnp` / `lsof -i -P -n` nếu không có `ss`.)

Chạy từ xa:
```bash
ssh user@ip "sudo ss -tnp | awk 'NR>1{print \$5}' | cut -d: -f1 | sort | uniq -c | sort -rn"
```

### Bước 2 — IP tấn công từ log

```bash
# SSH brute force
sudo grep -h "Failed password" /var/log/auth.log /var/log/secure 2>/dev/null \
  | grep -oE 'from [0-9.]+' | awk '{print $2}' | sort | uniq -c | sort -rn

# Ai đăng nhập thành công
last -ai | head -n 30
sudo grep "Accepted" /var/log/auth.log 2>/dev/null | tail -n 30

# Web: top IP truy cập
awk '{print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head -n 20

# IP có dấu hiệu scan/exploit: nhiều 404/403/500 hoặc path lạ
awk '$9 ~ /^(403|404|500)$/ {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
grep -Ei 'flag|etc/passwd|\.\./|curl|wget|select |union' /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -rn
```

### Bước 3 — Outbound lạ (dấu hiệu backdoor/reverse shell)

```bash
# Kết nối ra ngoài không phải do service
sudo ss -tnp state established | grep -v ':80\|:443'

# Process đang mở socket
sudo lsof -i -P -n | grep -v LISTEN

# Port đang listen (phát hiện port lạ)
sudo ss -tulpn
```
Nếu process lạ (`sh`, `bash`, `python`, `nc`, `socat`) giữ kết nối outbound → `ps -fp <PID>`, `ls -l /proc/<PID>/cwd`, `cat /proc/<PID>/cmdline`.

### Bước 4 — Bắt traffic để soi IP

```bash
sudo tcpdump -nn -i any port 80 -c 200
sudo iftop -nNP
sudo nethogs
sudo conntrack -L 2>/dev/null | grep ':80 ' | awk '{print $5}' | cut -d= -f2 | sort | uniq -c | sort -rn
```
Mạnh hơn: `Suricata` (IDS + alert IP), `Zeek` (`conn.log`, `http.log`).

### Bước 5 — Self-check máy mình

```bash
sudo ss -tulpn
nmap -Pn -sT -p- <ip-may-service>   # quét từ máy khác
```
Port lạ đang mở → `ss -tulpn` + `ps -fp` tìm process, kill và điều tra.

### Bước 6 — Quét IP bằng nmap qua SSH

**Hướng A — chạy nmap ngay trên máy service** (nếu đó là nơi nhìn thấy traffic):

```bash
ssh -t user@ip "sudo nmap -sn 10.x.x.0/24"
ssh -t user@ip "sudo nmap -sT -Pn -p- 10.x.x.5"
ssh -t user@ip "sudo nmap -sV -Pn -p 80,443,22 10.x.x.5"
ssh -t user@ip "sudo tcpdump -nn -i any port 80 -c 200"
```

Không có nmap:
```bash
ssh user@ip 'for p in 22 80 443 3306 8080; do (echo >/dev/tcp/10.x.x.5/$p) 2>/dev/null && echo "$p open"; done'
```

**Hướng B — quét từ máy local qua tunnel SSH** (khi mạng chỉ reachable từ máy service):

```bash
# 1) Mở SOCKS5 proxy qua SSH
ssh -N -D 1080 user@ip &
# 2) Quét qua proxy — bắt buộc -sT (TCP connect), KHÔNG dùng -sS/-sn
proxychains4 nmap -sT -Pn -p 80,443,22 10.x.x.5

# Hoặc chuyển 1 cổng cụ thể
ssh -N -L 8888:10.x.x.5:80 user@ip    # localhost:8888 -> 10.x.x.5:80
curl http://localhost:8888
```
Lưu ý: nmap qua SOCKS bị giới hạn (chỉ `-sT`, chậm, không UDP/OS detection). Nếu scan trực tiếp được từ local thì đơn giản hơn.

### Bước 7 — Subnet nội bộ (thận trọng luật giải)

Quét subnet thường là phía tấn công, không phải phòng thủ. Nếu chỉ muốn biết mạng nội bộ:

```bash
ip a; ip route
ip neigh
sudo arp-scan --localnet          # hoặc nmap -sn 10.x.x.0/24
```

### Bước 8 — Chặn IP xấu

```bash
sudo iptables -I INPUT -s <IP_XAU> -j DROP
sudo apt install -y fail2ban
sudo fail2ban-client status sshd
```
Đừng chặn dải mạng rộng kẻo chặn nhầm IP checker/BTC. Lưu log để phân tích sau.

---

## 8. Bộ tool gợi ý

| Mục đích | Tool |
|---|---|
| SAST / review | Semgrep, CodeQL, Bandit (Python), gosec (Go), njsscan, Retire.js |
| Host IDS / integrity | Wazuh, AIDE, Tripwire, osquery, Falco |
| Audit hệ thống | auditd, `ausearch`, `aureport` |
| Network IDS | Suricata, Zeek, tcpdump |
| Web defense | ModSecurity + OWASP CRS, CrowdSec, Nginx rate limit, Fail2ban |
| Hardening check | Lynis, OpenSCAP, CIS Benchmarks |
| Tự động hóa | Ansible, script bash/Python backup–restore–watchdog |
| Phát hiện truy cập file | `inotifywait`, `pspy`, canary token |

---

## 9. Lỗi hay gặp cần tránh

- Patch làm sai format response → checker fail, mất điểm oan.
- Chặn nhầm IP checker hoặc tắt port scorer cần.
- Chạy lại service bằng root hoặc để flag `644`.
- Chỉ vá 1 lỗ mà không kiểm tra các lỗ tương tự (cùng pattern).
- Không backup trước khi sửa → patch lỗi là service chết cả round.
- Quên auditd phải chạy trên host khi service nằm trong Docker.

---

## 10. Tóm tắt thứ tự nhanh

1. Verify checker → snapshot bản đã vá.
2. Khóa quyền flag + non-root.
3. Firewall.
4. Bật auditd / inotify / log / watchdog.
5. Tự test lại lỗ hổng cũ.
6. Chuẩn bị script restore / isolate.
7. Trực log realtime.

**SSH nhanh**: `ss -tnp` xem ai đang kết nối → soi log SSH/web lấy IP tấn công → kiểm tra outbound lạ → soi port lạ → chặn IP xấu bằng iptables/fail2ban.
