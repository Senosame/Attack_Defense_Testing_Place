#!/usr/bin/env python3
"""ftrace-based execve sensor for the ADCTF blue-team lab.

Why not auditd? The lab kernel boots with Linux audit disabled
(audit_enabled=0), so auditd/auditctl netlink calls fail with EPERM inside
this VM. This sensor reads the sched_process_exec tracepoint from tracefs,
filters events to the target victim container using /proc/<pid>/cgroup, and
emits auditd-style EXECVE records. See audit.rules for the equivalent
auditd configuration to use on a host where audit is enabled.
"""
import json
import os
import re
import select
import signal
import sys
import time
from datetime import datetime, timezone

INSTANCE = "/sys/kernel/tracing/instances/adlab"
TRACE_PIPE = os.path.join(INSTANCE, "trace_pipe")
TRACE_ON = os.path.join(INSTANCE, "tracing_on")
LOG_FILE = os.environ.get("AUDIT_LOG", "/logs/audit/audit.log")
TARGET_CID = os.environ.get("TARGET_CID", "").strip()
TARGET_LABEL = os.environ.get("TARGET_LABEL", "victim-web")

LINE_RE = re.compile(
    r"^\s*(?P<comm>.*?)-(?P<tpid>\d+)\s+\[[^\]]+\]\s+\S+\s+[\d.]+:\s+"
    r"sched_process_exec:\s+filename=(?P<filename>.*)\s+pid=(?P<pid>\d+)\s+old_pid=(?P<old_pid>\d+)\s*$"
)

SEQ = 0
running = True


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def write_file(path, value):
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(str(value))
    except OSError:
        pass


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def proc_info(pid):
    info = {"ppid": "0", "uid": "?", "gid": "?", "comm": "", "exe": "", "cmdline": "", "cgroup": ""}
    status = read_text(f"/proc/{pid}/status")
    for line in status.splitlines():
        if line.startswith("Name:"):
            info["comm"] = line.split(":", 1)[1].strip()
        elif line.startswith("PPid:"):
            info["ppid"] = line.split(":", 1)[1].strip()
        elif line.startswith("Uid:"):
            parts = line.split(":", 1)[1].split()
            if parts:
                info["uid"] = parts[1] if len(parts) > 1 else parts[0]
        elif line.startswith("Gid:"):
            parts = line.split(":", 1)[1].split()
            if parts:
                info["gid"] = parts[1] if len(parts) > 1 else parts[0]
    info["cmdline"] = read_text(f"/proc/{pid}/cmdline").strip("\x00").replace("\x00", " ").strip()
    try:
        info["exe"] = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        info["exe"] = ""
    info["cgroup"] = read_text(f"/proc/{pid}/cgroup")
    return info


def setup_tracefs():
    if not os.path.isdir(os.path.join(INSTANCE, "events")):
        os.makedirs(INSTANCE, exist_ok=True)
    write_file(os.path.join(INSTANCE, "tracing_on"), 0)
    write_file(os.path.join(INSTANCE, "buffer_size_kb"), 8192)
    write_file(os.path.join(INSTANCE, "trace"), "")
    write_file(os.path.join(INSTANCE, "events/sched/sched_process_exec/enable"), 1)
    write_file(TRACE_ON, 1)


def emit(comm, pid, filename):
    global SEQ
    info = proc_info(pid)
    if not info["cgroup"]:
        return  # process already exited; cannot attribute to a container safely
    if TARGET_CID and TARGET_CID not in info["cgroup"]:
        return
    SEQ += 1
    def jq(value):
        return json.dumps(value, ensure_ascii=False)
    record = (
        f"type=EXECVE msg=audit({utc_now()}:{SEQ}): pid={pid} ppid={info['ppid']} "
        f"uid={info['uid']} gid={info['gid']} comm={jq(info['comm'] or comm)} "
        f"exe={jq(info['exe'] or filename)} cmdline={jq(info['cmdline'])} "
        f"filename={jq(filename)} container={jq(TARGET_LABEL)} res=success"
    )
    try:
        os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(record + "\n")
    except OSError as exc:
        print(f"sensor: cannot write audit log: {exc}", file=sys.stderr, flush=True)
    print(record, flush=True)


def stop_handler(signum, frame):
    global running
    running = False


def main():
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    setup_tracefs()
    print(f"[*] exec sensor watching {TARGET_LABEL} (cid={TARGET_CID[:12]}), log={LOG_FILE}", flush=True)
    try:
        fd = os.open(TRACE_PIPE, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        print(f"sensor: cannot open {TRACE_PIPE}: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
    buf = ""
    try:
        while running:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                continue
            if not data:
                continue
            buf += data.decode("utf-8", "replace")
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                match = LINE_RE.match(line)
                if not match:
                    continue
                try:
                    emit(match.group("comm"), match.group("pid"), match.group("filename"))
                except Exception as exc:  # keep sensor alive on odd processes
                    print(f"sensor: emit error: {exc}", file=sys.stderr, flush=True)
    finally:
        write_file(TRACE_ON, 0)
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.rmdir(INSTANCE)  # best-effort cleanup of the tracefs instance
        except OSError:
            pass


if __name__ == "__main__":
    main()
