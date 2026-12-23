"""Real loopback connections to the packaged binary, using only synthetic credentials."""
import contextlib
import os
from pathlib import Path
import re
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import machine_smoke as fixture

IP = fixture.IP


@contextlib.contextmanager
def running(exe, mode, **extra):
    fixture.revoked.clear()
    fixture.watched.clear()
    fixture.nodes.clear()
    fixture.reports.clear()
    with tempfile.TemporaryDirectory() as state, fixture.ThreadingHTTPServer((IP, 0), fixture.Gateway) as gateway, \
            socketserver.ThreadingTCPServer((IP, 0), fixture.Echo) as echo, tempfile.TemporaryFile() as logs:
        for server in (gateway, echo):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        with socket.socket() as reserved:
            reserved.bind((IP, 0))
            port = reserved.getsockname()[1]
        config = dict(protocol="vless", network="tcp", server_port=port)
        fixture.nodes.append(dict(id=77, user_set=1, config=config))
        env = dict(MICLOUD_MACHINE_ID="1", MICLOUD_TOKEN=fixture.TOKEN, MICLOUD_BIND=IP,
                   MICLOUD_PRIVATE_TARGETS=IP + "/32", MICLOUD_STATE=state,
                   MICLOUD_GATEWAY=f"http://{IP}:{gateway.server_port}", PATH=os.environ["PATH"], **extra)
        if mode:
            env["MICLOUD_LOG_LEVEL"] = mode
        proc = subprocess.Popen([exe], env=env, stderr=logs)
        try:
            assert fixture.watched.wait(8), "no monitor"
            deadline = time.monotonic() + 8
            while b"configuration applied" not in os.pread(logs.fileno(), 8192, 0):
                assert time.monotonic() < deadline and proc.poll() is None
                time.sleep(.02)
            yield proc, (IP, port), echo.server_address[1], logs
        finally:
            proc.terminate()
            try:
                assert proc.wait(15) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                for server in (gateway, echo):
                    server.shutdown()


def request(port, address=IP):
    return (b"\0" + uuid.UUID(fixture.users[0]["uuid"]).bytes + b"\x00\x01"
            + struct.pack("!H", port) + b"\x01" + socket.inet_aton(address))


def send(addr, data, success=False):
    with socket.create_connection(addr, 3) as c:
        c.sendall(data)
        if success:
            with c.makefile("rb") as stream:
                assert stream.read(4) == b"\0\0ok"
        else:
            try:
                assert not c.recv(1)
            except ConnectionResetError:
                pass


def smoke(exe, mode, count):
    with running(exe, mode, **({"MICLOUD_LOG_ACCESS": "true"} if mode == "debug" else {})) as (proc, addr, port, logs):
        send(addr, request(port) + b"ok", True)
        for i in range(count):
            send(addr, bytes(18))
        send(addr, request(port, "127.0.0.2"))
        with socket.socket() as refused:
            refused.bind((IP, 0))
            send(addr, request(refused.getsockname()[1]))
        time.sleep(.15)
        proc.terminate()
        assert proc.wait(12) == 0
        data = os.pread(logs.fileno(), 65536, 0).decode()
        for token in (fixture.TOKEN, fixture.users[0]["uuid"], IP, "127.0.0.2"):
            assert token not in data, "unredacted log"
        if mode == "error":
            assert "node=77" not in data
        else:
            assert "auth_failed=" + str(count) in data and "denied=1" in data and "connect_failed=1" in data, data
        if mode == "debug":
            assert len(re.findall(r"^(DEBUG|ACCESS) ", data, re.M)) == 64
            assert "samples_suppressed=" in data and "ACCESS node=77" in data
            assert "staged_up_bytes=2 staged_down_bytes=2" in data, data
        else:
            assert "ACCESS node=" not in data and "DEBUG node=" not in data
        print("PASS", mode or "default warn", "auth failures", count)


def periodic(exe):
    with running(exe, "info", MICLOUD_LOG_SUMMARY_INTERVAL="5") as (_, addr, port, logs):
        with socket.create_connection(addr, 3) as client:
            client.sendall(request(port) + b"ok")
            with client.makefile("rb") as stream:
                assert stream.read(4) == b"\x00\x00ok"
                send(addr, bytes(18))
                deadline = time.monotonic() + 12
                while True:
                    text = os.pread(logs.fileno(), 65536, 0).decode()
                    if "active_connections=1 online_users=1" in text and "auth_failed=1" in text:
                        break
                    assert time.monotonic() < deadline, text
                    time.sleep(.1)
                assert "authenticated=1" in text
                assert "ACCESS node=" not in text and "DEBUG node=" not in text
        print("PASS live info window, online counts and redaction")


if __name__ == "__main__":
    periodic(sys.argv[1])
    for level, n in ((None, 5), ("debug", 128), ("error", 2)):
        smoke(sys.argv[1], level, n)
