import json
import os
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote


class Storage:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                    account TEXT PRIMARY KEY,
                    password TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    account TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS readings (
                    reading_id INTEGER PRIMARY KEY,
                    receipt_id INTEGER UNIQUE NOT NULL,
                    account TEXT NOT NULL,
                    value INTEGER NOT NULL,
                    secret TEXT NOT NULL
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

    def session_account(self):
        token = self.headers.get("X-Session")
        if not token:
            return None
        with self.server.app.storage.connect() as conn:
            row = conn.execute(
                "SELECT account FROM sessions WHERE token = ?", (token,)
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
        if path.startswith("/api/readings/"):
            account = self.session_account()
            if not account:
                self.respond(401, {"error": "no session"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT reading_id, account, value, secret FROM readings "
                    "WHERE reading_id = ?",
                    (path.split("/")[-1],),
                ).fetchone()
            if not row:
                self.respond(404, {"error": "no such reading"})
                return
            if row[1] != account:
                self.respond(403, {"error": "not your reading"})
                return
            self.respond(200, {"reading_id": row[0], "owner": row[1],
                               "value": row[2], "secret": row[3]})
            return
        if path.startswith("/api/receipts/"):
            if not self.session_account():
                self.respond(401, {"error": "no session"})
                return
            # The receipt answers any signed-in account, not only its owner.
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT reading_id, receipt_id, account, value, secret "
                    "FROM readings WHERE receipt_id = ?",
                    (path.split("/")[-1],),
                ).fetchone()
            if not row:
                self.respond(404, {"error": "no such receipt"})
                return
            self.respond(200, {"reading_id": row[0], "receipt_id": row[1],
                               "account": row[2], "value": row[3], "secret": row[4]})
            return
        self.respond(404, {"error": "not found"})

    def post(self, path):
        if path == "/api/accounts":
            body = self.json_body()
            if not isinstance(body, dict) or not all(
                isinstance(body.get(k), str) and body.get(k)
                for k in ("account", "password")
            ):
                self.respond(400, {"error": "account and password required"})
                return
            with self.server.app.storage.connect() as conn:
                if conn.execute(
                    "SELECT 1 FROM accounts WHERE account = ?", (body["account"],)
                ).fetchone():
                    self.respond(409, {"error": "account taken"})
                    return
                conn.execute(
                    "INSERT INTO accounts (account, password) VALUES (?, ?)",
                    (body["account"], body["password"]),
                )
            self.respond(201, {"account": body["account"]})
            return
        if path == "/api/session":
            body = self.json_body()
            if not isinstance(body, dict):
                self.respond(400, {"error": "json body required"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT password FROM accounts WHERE account = ?",
                    (body.get("account"),),
                ).fetchone()
            if not row or row[0] != body.get("password"):
                self.respond(401, {"error": "bad credentials"})
                return
            token = secrets.token_hex(24)
            with self.server.app.storage.connect() as conn:
                conn.execute(
                    "INSERT INTO sessions (token, account) VALUES (?, ?)",
                    (token, body["account"]),
                )
            self.respond(200, {"token": token})
            return
        if path == "/api/readings":
            account = self.session_account()
            if not account:
                self.respond(401, {"error": "no session"})
                return
            body = self.json_body()
            if not isinstance(body, dict) or not isinstance(body.get("value"), int) \
                    or isinstance(body.get("value"), bool) \
                    or not isinstance(body.get("secret"), str):
                self.respond(400, {"error": "value and secret required"})
                return
            reading_id = body.get("reading_id")
            if reading_id is not None and (not isinstance(reading_id, int)
                                           or isinstance(reading_id, bool)
                                           or reading_id < 1):
                self.respond(400, {"error": "reading_id must be a positive integer"})
                return
            with self.server.app.storage.connect() as conn:
                if reading_id is None:
                    reading_id = self.next_id(conn)
                elif conn.execute(
                    "SELECT 1 FROM readings WHERE reading_id = ?", (reading_id,)
                ).fetchone():
                    self.respond(409, {"error": "reading exists"})
                    return
                conn.execute(
                    "INSERT INTO readings (reading_id, receipt_id, account, "
                    "value, secret) VALUES (?, ?, ?, ?, ?)",
                    (reading_id, reading_id, account, body["value"], body["secret"]),
                )
            # The service assigns both numbers and returns them to the push.
            self.respond(201, {"reading_id": reading_id, "receipt_id": reading_id})
            return
        self.respond(404, {"error": "not found"})

    @staticmethod
    def next_id(conn):
        row = conn.execute("SELECT MAX(reading_id) FROM readings").fetchone()
        return (row[0] or 0) + 1


class App:
    def __init__(self, storage):
        self.storage = storage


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
        os.environ.get("HOST", "0.0.0.0"), 8000, os.environ.get("DB_PATH", "/data/meter.db")
    )
    server.serve_forever()
