import json
import os
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

ID_RE = re.compile(r"^[0-9a-f]{16}$")


class Storage:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS records (
                    id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    text TEXT NOT NULL
                );
                """
            )

    def connect(self):
        return sqlite3.connect(self.db_path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def respond(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            return json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return None

    def session_user(self):
        token = self.headers.get("X-Session")
        if not token:
            return None
        with self.server.app.storage.connect() as conn:
            row = conn.execute(
                "SELECT username FROM sessions WHERE token = ?", (token,)
            ).fetchone()
        return row[0] if row else None

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        if self.server.fail:
            self.respond(500, {"error": "internal"})
            return
        path = unquote(self.path.split("?")[0])
        if method == "GET":
            self.get(path)
        elif method == "POST":
            self.post(path)
        else:
            self.respond(405, {"error": "method not allowed"})

    def get(self, path):
        if path == "/healthz":
            self.respond(200, {"ok": True})
            return
        match = re.match(r"^/api/records/([^/]+)$", path)
        if match:
            user = self.session_user()
            if not user:
                self.respond(401, {"error": "no session"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT id, owner, text FROM records WHERE id = ?",
                    (match.group(1),),
                ).fetchone()
            if not row:
                self.respond(404, {"error": "no such record"})
                return
            self.respond(200, {"id": row[0], "owner": row[1], "text": row[2]})
            return
        self.respond(404, {"error": "not found"})

    def post(self, path):
        if path == "/api/users":
            body = self.json_body()
            if not isinstance(body, dict) or not all(
                isinstance(body.get(k), str) and body.get(k)
                for k in ("username", "password")
            ):
                self.respond(400, {"error": "username and password required"})
                return
            with self.server.app.storage.connect() as conn:
                if conn.execute(
                    "SELECT 1 FROM users WHERE username = ?", (body["username"],)
                ).fetchone():
                    self.respond(409, {"error": "username taken"})
                    return
                conn.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (body["username"], body["password"]),
                )
            self.respond(201, {"username": body["username"]})
            return
        if path == "/api/session":
            body = self.json_body()
            if not isinstance(body, dict):
                self.respond(400, {"error": "json body required"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT password FROM users WHERE username = ?",
                    (body.get("username"),),
                ).fetchone()
            if not row or row[0] != body.get("password"):
                self.respond(401, {"error": "bad credentials"})
                return
            token = secrets.token_hex(24)
            with self.server.app.storage.connect() as conn:
                conn.execute(
                    "INSERT INTO sessions (token, username) VALUES (?, ?)",
                    (token, body["username"]),
                )
            self.respond(200, {"token": token})
            return
        if path == "/api/records":
            user = self.session_user()
            if not user:
                self.respond(401, {"error": "no session"})
                return
            body = self.json_body()
            if not isinstance(body, dict) or not all(
                isinstance(body.get(k), str) for k in ("id", "text")
            ):
                self.respond(400, {"error": "id and text required"})
                return
            if not ID_RE.match(body["id"]):
                self.respond(400, {"error": "id must be 16 hex characters"})
                return
            with self.server.app.storage.connect() as conn:
                if conn.execute(
                    "SELECT 1 FROM records WHERE id = ?", (body["id"],)
                ).fetchone():
                    self.respond(409, {"error": "record exists"})
                    return
                conn.execute(
                    "INSERT INTO records (id, owner, text) VALUES (?, ?, ?)",
                    (body["id"], user, body["text"]),
                )
            self.respond(201, {"id": body["id"]})
            return
        self.respond(404, {"error": "not found"})


class App:
    def __init__(self, storage):
        self.storage = storage
        self.fail = False


def make_server(host, port, db_path):
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    app = App(Storage(db_path))
    server.app = app
    server.storage = app.storage
    server.fail = False
    return server


if __name__ == "__main__":
    server = make_server(
        os.environ.get("HOST", "0.0.0.0"), 8000, os.environ.get("DB_PATH", "/data/notes.db")
    )
    server.serve_forever()