#!/usr/bin/env python3
"""Read-only Linux/systemd diagnostics for micloud-node-rs 0.2.x.
Run with sudo systemd-run --unit=micloud-observe --collect /usr/bin/python3 -I -B /absolute/path/micloud-observe.py 24
Output is a new mode-0600 file in /var/log. No sockets, account IDs, hostnames, credentials or raw messages are exported.
"""
import collections
import datetime
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

UNIT = "micloud-node-rs.service"
STATE = Path("/var/lib/micloud-node-rs")
PROC = Path("/proc")
STEP = 60

def utc(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def command(args):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                       timeout=12, env={"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C"})
    if p.returncode:
        raise OSError("service tools unavailable")
    return p.stdout.decode("utf-8", errors="replace")

def status():
    data = command(["systemctl", "show", UNIT, "--no-pager", "--property=LoadState,ActiveState,MainPID,NRestarts,Result"])
    return dict(line.split("=", 1) for line in data.splitlines() if "=" in line)

def classify(line):
    # Only these fixed names and numeric counters reach disk.
    line = line.lower()
    if line.startswith("configuration applied, active landing nodes"):
        return "applied"
    if "out of memory" in line or "oom-kill" in line or "oom_kill" in line:
        return "out_of_memory"
    if "panicked at" in line:
        return "panic"
    if "scheduled restart" in line:
        return "restart"
    if "main process exited" in line or "failed with result" in line:
        return "failed"
    if "too many open files" in line:
        return "fd_limit"
    if "address already in use" in line:
        return "port_conflict"
    if "no space left" in line:
        return "disk_full"
    for prefix, category in (("configuration:", "config"), ("billing retry ", "retry"),
                             ("report ", "report"), ("billing:", "billing"),
                             ("monitor disconnected:", "monitor"), ("error:", "startup")):
        if line.startswith(prefix):
            match = re.search(r"\b(401|403|404|429|5\d\d)\b", line)
            if match:
                return category + "_http_" + match.group(1)
            for phrase, tag in (("timed out","timeout"),("timeout","timeout"),("deadline","timeout"),
                                ("certificate","cert"),("dns","dns"),("refused","refused"),
                                ("permission denied","permission"),("missing billing acknowledgement","no_ack"),
                                ("invalid billing spool","invalid_batch"),("invalid gateway response","invalid_response")):
                if phrase in line:
                    return category + "_" + tag
            return category
    return "other"

def errors(start, end):
    # Journal timestamps are inclusive. Move the upper bound to the end of the preceding second.
    if end <= start:
        return {"clock_adjustment": 1}
    lines = command(["journalctl", "-q", "--no-pager", "-u", UNIT, "-o", "cat", "-n", "2001",
                     "--since=@" + str(start), "--until=@" + str(end-1) + ".999999"]).splitlines()
    counts = dict(collections.Counter(classify(x) for x in lines[-2000:]))
    if len(lines) > 2000:
        counts["truncated"] = 1
    return counts

def backlog(now):
    count = size = age = 0
    with os.scandir(STATE) as dirs:
        for d in dirs:
            if not d.name.isdigit() or not d.is_dir(follow_symlinks=False):
                continue
            with os.scandir(d.path) as files:
                for f in files:
                    if not f.name.endswith(".json") or not f.is_file(follow_symlinks=False):
                        continue
                    try:
                        st = f.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    count += 1
                    size += st.st_size
                    age = max(age, int(now - st.st_mtime))
                    if count >= 10000:
                        return dict(files=count, bytes=size, oldest_s=age, capped=True)
    return dict(files=count, bytes=size, oldest_s=age)

def process(row, previous, now):
    info = status()
    state = info.get("ActiveState")
    row["state"] = state if state in {"active","inactive","activating","deactivating","failed","reloading"} else "unknown"
    row["restarts"] = int(info.get("NRestarts","0"))
    pid = int(info.get("MainPID","0"))
    if pid < 1:
        return None
    base = PROC / str(pid)
    # stat begins with PID and a parenthesized task name. Start counting at the state field.
    raw = (base/"stat").read_text().rsplit(")",1)[1].split()
    identity = (pid, raw[19])
    cpu = (int(raw[11]) + int(raw[12])) / os.sysconf("SC_CLK_TCK")
    row["uptime_s"] = max(0, int(float((PROC/"uptime").read_text().split()[0]) - int(raw[19])/os.sysconf("SC_CLK_TCK")))
    row["cpu_pct_one_core"] = None
    if previous:
        if identity != previous[0]:
            row["new_process"] = True
        elif now > previous[1] and cpu >= previous[2]:
            row["cpu_pct_one_core"] = round(100 * (cpu - previous[2]) / (now - previous[1]), 2)
    for line in (base/"status").read_text().splitlines():
        key = line.split(":",1)[0]
        name = {"VmRSS":"rss_kib","VmHWM":"peak_rss_kib","VmSwap":"swap_kib","Threads":"threads"}.get(key)
        if name:
            row[name] = int(line.split()[1])
    with os.scandir(base/"fd") as fds:
        row["open_fds"] = sum(1 for _ in fds)
    return identity, now, cpu

def sample(start, previous):
    end = int(time.time())
    row = {"utc":utc(end), "window_s":end-start}
    try:
        previous = process(row, previous, time.monotonic())
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        row["process_read_error"] = True
        previous = None
    try:
        row["pending"] = backlog(end)
    except OSError:
        row["pending"] = None
    try:
        row["events"] = errors(start, end)
    except (OSError, subprocess.TimeoutExpired):
        row["events"] = None
    return row, end, previous

def main(hours):
    if not 1 <= hours <= 168:
        raise SystemExit("Hours must be 1 through 168.")
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("Requires Linux and root to read service statistics.")
    if status().get("LoadState") != "loaded":
        raise SystemExit("micloud-node-rs.service is not installed.")
    dest = "/var/log/micloud-observe-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + ".jsonl"
    os.umask(0o077)
    with open(dest, "x", encoding="utf-8") as f:
        print("Writing counters to",dest,flush=True)
        previous = None
        start = int(time.time()) - STEP
        due = time.monotonic()
        deadline = due + hours*3600
        while True:
            row,start,previous = sample(start,previous)
            f.write(json.dumps(row, separators=(",",":"))+"\n")
            f.flush()
            if due >= deadline:
                break
            due = min(deadline, max(due + STEP,time.monotonic()))
            time.sleep(max(0,due - time.monotonic()))

if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv)>1 else 24)
