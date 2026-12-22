"""Linux-only loopback test of the release binary, with a synthetic Gateway."""
import base64
import contextlib
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

IP = "127.0.0.1"
TOKEN = uuid.uuid4().hex
revoked = threading.Event()
watched = threading.Event()
reports = []
clients = []
payload = b"machine smoke"
users = [dict(id=i + 1, uuid=str(uuid.uuid4()), speed_limit=0,
              device_limit=1, blocked_services=3) for i in range(10000)]
nodes = []


class Gateway(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def check(self, path):
        assert self.headers.get("Authorization") == "Bearer " + TOKEN
        assert self.path == "/api/v2/server/" + path + "?machine_id=1"

    def reply(self, data):
        b = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        self.check("report")
        reports.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.reply({"data": True})

    def do_GET(self):
        if "snapshot" in self.path:
            self.check("machine/snapshot")
            self.reply(dict(machine_id=1, nodes=nodes, users={1: users[int(revoked.is_set()):]}))
            return
        self.check("machine/agent")
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        while True:
            h = self.rfile.read(2)
            if not h or h[0] == 136:
                return
            assert h[0] == 129 and h[1] & 128
            n = h[1] & 127
            if n == 126:
                n = int.from_bytes(self.rfile.read(2), "big")
            assert n < 65536
            mask = self.rfile.read(4)
            body = bytes(x ^ mask[i % 4] for i, x in enumerate(self.rfile.read(n)))
            sample = json.loads(body)
            assert sample["watch"] and sample["memTotal"] > 0 and sample["cpuCores"] > 0
            msg = json.dumps({"versions": [int(revoked.is_set()), 1]}).encode()
            self.wfile.write(bytes([129, len(msg)]) + msg)
            watched.set()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def rss(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise RuntimeError("no resident size")


def measure(exe, directory, http, echo):
    with contextlib.ExitStack() as stack:
        for i in range(36):
            sock = stack.enter_context(socket.socket())
            sock.bind((IP, 0))
            config = dict(protocol="vless" if i % 2 == 0 else "vmess",
                          network="tcp", server_port=sock.getsockname()[1])
            nodes.append(dict(id=i + 1, user_set=1, config=config))
    env = dict(MICLOUD_MACHINE_ID="1", MICLOUD_TOKEN=TOKEN, MICLOUD_BIND=IP,
               MICLOUD_PRIVATE_TARGETS="127.0.0.1/32", MICLOUD_STATE=directory, MICLOUD_GATEWAY=f"http://{IP}:{http.server_port}",
               PATH=os.environ["PATH"])
    proc = subprocess.Popen([exe], env=env)
    try:
        assert watched.wait(10), "no WebSocket telemetry"
        time.sleep(1)
        for n in nodes:
            with socket.create_connection((IP, n["config"]["server_port"]), 3):
                pass
        time.sleep(.4)
        print("36 listeners (18 VLESS + 18 VMess), 10,000 shared users, idle RSS KiB", rss(proc.pid))
        request = (b"\x00" + uuid.UUID(users[0]["uuid"]).bytes + b"\x00\x01"
                   + struct.pack("!H", echo.server_address[1]) + b"\x01" + socket.inet_aton(IP))
        for _ in range(100):
            client = socket.create_connection((IP, nodes[0]["config"]["server_port"]), 5)
            clients.append(client)
            client.sendall(request + payload)
            with client.makefile("rb") as stream:
                assert stream.read(len(payload) + 2) == b"\x00\x00" + payload
        print("100 open VLESS connections, RSS KiB", rss(proc.pid))
        revoked.set()
        clients[0].settimeout(16)
        assert clients[0].recv(1) == b"", "revocation failed"
        assert all(c.recv(1) == b"" for c in clients[1:])
    finally:
        for c in clients:
            c.close()
        proc.terminate()
        try:
            assert proc.wait(20) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    usage = [r for r in reports if r["traffic"]]
    assert all(r["billing_batch"] for r in usage)
    assert len({r["billing_batch"] for r in usage}) == len(usage)
    assert [sum(r["traffic"]["1"][i] for r in usage) for i in range(2)] == [len(payload)*100]*2
    print("PASS WebSocket, snapshot reload, revocation, traffic totals and shutdown")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as state, ThreadingHTTPServer((IP, 0), Gateway) as server, \
            socketserver.ThreadingTCPServer((IP, 0), Echo) as echo:
        for srv in (server, echo):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        measure(sys.argv[1], state, server, echo)
