import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Server:
    def __init__(self, server, host, port):
        self.server = server
        self.host = host
        self.port = port

    @property
    def app(self):
        return self.server.app

    @property
    def fail(self):
        return self.server.fail

    @fail.setter
    def fail(self, value):
        self.server.fail = value

    @property
    def base_url(self):
        return f"http://{self.host}:{self.port}"

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()


def start_app(service, tmp_dir, port=None):
    path = ROOT / "services" / service / "app.py"
    spec = importlib.util.spec_from_file_location(f"adplatf_toy_{service}_app", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    port = port or free_port()
    server = module.make_server("127.0.0.1", port, os.path.join(str(tmp_dir), f"{service}.db"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return Server(server, "127.0.0.1", port)


def checker(service, *argv, port=18001):
    env = dict(os.environ)
    # The port of the service is the only environment input of the checker,
    # the team address travels in the command line.
    env["ADPLATF_SERVICE_PORT"] = str(port)
    script = ROOT / "checkers" / service / "checker.py"
    argv = list(argv)
    # The checker reaches the service at the team address, so every call
    # points it at the local test app.
    if len(argv) >= 4:
        argv[3] = "127.0.0.1"
    proc = subprocess.run(
        [sys.executable, str(script), *argv],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=60,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"checker {service} exited {proc.returncode}: {proc.stderr.strip()}"
        )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        raise AssertionError(
            f"checker {service} printed no JSON object: {proc.stdout!r}"
        )
    if not isinstance(data, dict):
        raise AssertionError(f"checker {service} printed {data!r}, not an object")
    return data


def sploit(service, argv, url):
    script = ROOT / "sploits" / service / "sploit.py"
    env = dict(os.environ)
    env["ATTACK_DATA_URL"] = url
    return subprocess.run(
        [sys.executable, str(script), *argv],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(ROOT),
        timeout=60,
    )


def attack_data(records):
    port = free_port()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            body = json.dumps(records).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    def stop():
        server.shutdown()
        server.server_close()

    return f"http://127.0.0.1:{port}/attack_data", stop


def blocking_proxy(server, blocked_prefix):
    port = free_port()
    backend = server.port

    class ProxyHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            path = self.path.split("?")[0]
            if path.startswith(blocked_prefix):
                body = json.dumps({"error": "blocked"}).encode()
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.proxy("GET")

        def do_POST(self):
            self.proxy("POST")

        def proxy(self, method):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))) or None
            req = urllib.request.Request(f"http://127.0.0.1:{backend}{self.path}",
                                         data=body, method=method)
            for name, value in self.headers.items():
                req.add_header(name, value)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    raw, status = resp.read(), resp.status
            except urllib.error.HTTPError as err:
                raw, status = err.read(), err.code
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    proxy_server = ThreadingHTTPServer(("127.0.0.1", port), ProxyHandler)
    proxy_server.daemon_threads = True
    threading.Thread(target=proxy_server.serve_forever, daemon=True).start()

    def stop():
        proxy_server.shutdown()
        proxy_server.server_close()

    return port, stop