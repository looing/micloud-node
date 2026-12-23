"""Compare a Linux node binary and the pinned Go libraries on loopback."""
import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
from http.client import HTTPResponse
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse
import uuid

IP = "127.0.0.1"
MODES = ("reality", "anytls", "any-default", "ws", "header", "path", "wss")
smoke = runpy.run_path(str(Path(__file__).resolve().parents[1] / "machine_smoke.py"))
users = [dict(id=i, uuid=str(uuid.uuid4()), speed_limit=0, device_limit=0,
              blocked_services=0) for i in range(1, 4819)]
users[0]["uuid"] = "f6969248-0599-4b00-b997-30a82141511b"


class Legacy(smoke["Gateway"]):
    def do_GET(self):
        path = urlparse(self.path).path
        if path.endswith("/agent"):
            return super().do_GET()
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert body["machine_id"] == 1 and body["token"] == smoke["TOKEN"]
        config = self.server.config
        api = path.split("/")[-1]
        if api == "report":
            self.reply({"data": True})
        elif api == "nodes":
            self.reply({"nodes": [{"id": 454, "type": config["protocol"]}]})
        elif api == "config":
            self.reply(config)
        elif api == "user":
            self.reply({"users": users})
        else:
            self.send_error(404)

    do_POST = do_GET


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(7)
        try:
            if self.server.tag != "plain":
                sock = self.server.ctx.wrap_socket(sock, server_side=True)
            with sock:
                while buf := sock.recv(65536):
                    if self.server.tag == "handshake":
                        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n"
                                     b"Connection: close\r\n\r\nsite")
                        break
                    sock.sendall(buf)
        except OSError:
            # A successful REALITY session closes the upstream handshake early.
            pass


class Target(socketserver.ThreadingTCPServer):
    daemon_threads = True
    count = 0

    def __init__(self, tag):
        super().__init__((IP, 0), Handler)
        self.tag = tag
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain("echo.pem", "echo.key")
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if tag == "handshake":
            self.ctx.set_alpn_protocols(["h2", "http/1.1"])

    def get_request(self):
        conn = super().get_request()
        self.count += 1
        return conn


class PacketEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def check_site(port):
    ctx = ssl.create_default_context(cafile="echo.pem")
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((IP, port), timeout=3) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            with HTTPResponse(sock) as response:
                response.begin()
                if response.status != 200 or response.read() != b"site":
                    raise RuntimeError("ordinary HTTPS response mismatch")


def wrong_path(port, secure):
    with socket.create_connection((IP, port), timeout=3) as raw:
        sock = raw
        if secure:
            ctx = ssl.create_default_context(cafile="echo.pem")
            sock = ctx.wrap_socket(raw, server_hostname="localhost")
        with sock:
            sock.sendall(b"GET /incorrect HTTP/1.1\r\nHost: localhost\r\n"
                         b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
                         b"Sec-WebSocket-Version: 13\r\n"
                         b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
            with HTTPResponse(sock) as response:
                response.begin()
                if response.status != 404:
                    raise RuntimeError(f"wrong path returned {response.status}")


def config_for(mode, port, sk, pk, hp):
    if mode == "reality":
        return dict(protocol="vless", network="tcp", server_port=port, tls=2,
                    flow="xtls-rprx-vision",
                    tls_settings=dict(server_name="localhost", private_key=sk,
                                      public_key=pk, short_id="02030405", server_port=hp))
    cfg = dict(protocol="vmess", network="ws", server_port=port,
               networkSettings=dict(path="/check"))
    if mode in ("anytls", "any-default"):
        cfg = dict(protocol="anytls", server_port=port)
        if mode == "anytls":
            cfg["paddingScheme"] = ["stop=2", "0=30-30", "1=10-20"]
    if mode in ("wss", "anytls", "any-default"):
        cfg.update(tls=1, cert_config=dict(cert_mode="content",
                   cert_content=Path("echo.pem").read_text(),
                   key_content=Path("echo.key").read_text()))
    if mode in ("header", "path"):
        cfg["networkSettings"]["max_early_data"] = 128
        if mode == "header":
            cfg["networkSettings"]["early_data_header_name"] = "Sec-WebSocket-Protocol"
    return cfg


def await_listener(proc, port):
    # Read the local listener list without creating an extra handshake.
    deadline = time.monotonic() + 8
    address = f"0100007F:{port:04X}"
    while proc.poll() is None and time.monotonic() < deadline:
        if os.name == "nt":
            with socket.socket() as check:
                check.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                try:
                    check.bind((IP, port))
                except OSError as ex:
                    if ex.winerror in (10048, 10013):
                        return
                    raise
            time.sleep(.05)
            continue
        for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
            fields = line.split()
            if fields[1] == address and fields[3] == "0A":
                return
        time.sleep(.05)
    raise RuntimeError("listener failed to start")


def main(node, peer, modes):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", "echo.key", "-out", "echo.pem", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                   check=True, stderr=subprocess.DEVNULL)
    sk, pk = subprocess.check_output([peer, "fixture"], text=True).split()
    env = dict(PATH=os.environ["PATH"], TEST_SK=sk, TEST_PK=pk)
    web = ThreadingHTTPServer((IP, 0), Legacy)
    gateway = start(web)
    site = Target("handshake")
    hp = start(site)
    pp = start(Target("plain"))
    start(socketserver.ThreadingUDPServer((IP, pp), PacketEcho))
    tp = start(Target("tls"))

    def test(tag, mode):
        with socket.socket() as reserved:
            reserved.bind((IP, 0))
            port = reserved.getsockname()[1]
        web.config = config_for(mode, port, sk, pk, hp)
        if tag == "reference":
            args = [peer, "reference", str(port), str(hp), str(pp), str(tp), mode]
            server_env = env
        else:
            args = [node]
            server_env = dict(MICLOUD_MACHINE_API="legacy", MICLOUD_MACHINE_ID="1",
                              MICLOUD_TOKEN=smoke["TOKEN"], MICLOUD_BIND=IP,
                              MICLOUD_PRIVATE_TARGETS="127.0.0.1/32",
                              MICLOUD_STATE=str(Path.cwd() / ("state-" + mode)),
                              MICLOUD_GATEWAY=f"http://{IP}:{gateway}", PATH=env["PATH"])
        if os.name == "nt":
            server_env["SYSTEMROOT"] = env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        print("==", tag, mode, flush=True)
        proc = subprocess.Popen(args, env=server_env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
        try:
            await_listener(proc, port)
            before = site.count
            result = subprocess.run([peer, "test", str(port), str(pp), str(tp), mode],
                                    env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    timeout=50, text=True)
            print(result.stdout.replace(sk, "[redacted]"), flush=True)
            if result.returncode:
                raise RuntimeError("client failed")
            if mode == "reality":
                calls = site.count - before
                check_site(port)
                print("handshake target calls", calls, "ordinary HTTPS site ok", flush=True)
                if calls != 15 or site.count - before != 16:
                    raise RuntimeError("handshake target count mismatch")
            if mode in ("ws", "wss", "header", "path"):
                wrong_path(port, mode == "wss")
                print("incorrect path returned HTTP 404", flush=True)
            if proc.poll() is not None:
                raise RuntimeError("server exited during test")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                log = proc.communicate(timeout=4)[0]
            except subprocess.TimeoutExpired:
                proc.kill()
                log = proc.communicate()[0]
            print(log.replace(sk, "[redacted]").replace(smoke["TOKEN"], "[redacted]")[:500])

    failures = []
    for mode in modes:
        for tag in ("reference", "rust"):
            try:
                test(tag, mode)
            except Exception as exc:
                failures.append((tag, mode, str(exc)))
                print(failures[-1], flush=True)
    if failures:
        raise SystemExit(str(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", type=Path)
    parser.add_argument("peer", type=Path)
    parser.add_argument("modes", nargs="*")
    args = parser.parse_args()
    if set(args.modes) - set(MODES):
        parser.error("unknown protocol test")
    node, peer = args.node.resolve(), args.peer.resolve()
    with tempfile.TemporaryDirectory(prefix="micloud-parity-") as td:
        original = Path.cwd()
        try:
            os.chdir(td)
            main(node, peer, args.modes or MODES)
        finally:
            os.chdir(original)
