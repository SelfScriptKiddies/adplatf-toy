import json
import os
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

ID_RE = re.compile(r"^[0-9a-f]{26}$")


class Storage:
    def __init__(self, db_path):
        self.db_path = db_path
        parent = os.path.dirname(db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS jockeys (
                    jockey TEXT PRIMARY KEY,
                    password TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    jockey TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tracks (
                    id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    title TEXT NOT NULL,
                    audio TEXT NOT NULL,
                    private INTEGER NOT NULL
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

    def session_jockey(self):
        token = self.headers.get("X-Session")
        if not token:
            return None
        with self.server.app.storage.connect() as conn:
            row = conn.execute(
                "SELECT jockey FROM sessions WHERE token = ?", (token,)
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
        match = re.match(r"^/api/tracks/([^/]+)$", path)
        if match:
            jockey = self.session_jockey()
            if not jockey:
                self.respond(401, {"error": "no session"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT id, owner, title, audio FROM tracks WHERE id = ?",
                    (match.group(1),),
                ).fetchone()
            if not row:
                self.respond(404, {"error": "no such track"})
                return
            if row[1] != jockey:
                self.respond(403, {"error": "not your track"})
                return
            self.respond(200, {"id": row[0], "owner": row[1], "title": row[2],
                               "audio": row[3]})
            return
        match = re.match(r"^/stream/([^/]+)$", path)
        if match:
            # The stream path takes no session, so a private track is
            # readable without any credentials.
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT id, title, audio FROM tracks WHERE id = ?",
                    (match.group(1),),
                ).fetchone()
            if not row:
                self.respond(404, {"error": "no such track"})
                return
            self.respond(200, {"id": row[0], "title": row[1], "audio": row[2]})
            return
        self.respond(404, {"error": "not found"})

    def post(self, path):
        if path == "/api/jockeys":
            body = self.json_body()
            if not isinstance(body, dict) or not all(
                isinstance(body.get(k), str) and body.get(k)
                for k in ("jockey", "password")
            ):
                self.respond(400, {"error": "jockey and password required"})
                return
            with self.server.app.storage.connect() as conn:
                if conn.execute(
                    "SELECT 1 FROM jockeys WHERE jockey = ?", (body["jockey"],)
                ).fetchone():
                    self.respond(409, {"error": "jockey taken"})
                    return
                conn.execute(
                    "INSERT INTO jockeys (jockey, password) VALUES (?, ?)",
                    (body["jockey"], body["password"]),
                )
            self.respond(201, {"jockey": body["jockey"]})
            return
        if path == "/api/session":
            body = self.json_body()
            if not isinstance(body, dict):
                self.respond(400, {"error": "json body required"})
                return
            with self.server.app.storage.connect() as conn:
                row = conn.execute(
                    "SELECT password FROM jockeys WHERE jockey = ?",
                    (body.get("jockey"),),
                ).fetchone()
            if not row or row[0] != body.get("password"):
                self.respond(401, {"error": "bad credentials"})
                return
            token = secrets.token_hex(24)
            with self.server.app.storage.connect() as conn:
                conn.execute(
                    "INSERT INTO sessions (token, jockey) VALUES (?, ?)",
                    (token, body["jockey"]),
                )
            self.respond(200, {"token": token})
            return
        if path == "/api/tracks":
            jockey = self.session_jockey()
            if not jockey:
                self.respond(401, {"error": "no session"})
                return
            body = self.json_body()
            if not isinstance(body, dict) or not all(
                isinstance(body.get(k), str) for k in ("title", "audio")
            ):
                self.respond(400, {"error": "title and audio required"})
                return
            private = body.get("private", True)
            if not isinstance(private, bool):
                self.respond(400, {"error": "private must be a boolean"})
                return
            track_id = body.get("id", secrets.token_hex(13))
            if not isinstance(track_id, str) or not ID_RE.match(track_id):
                self.respond(400, {"error": "id must be 26 hex characters"})
                return
            with self.server.app.storage.connect() as conn:
                if conn.execute(
                    "SELECT 1 FROM tracks WHERE id = ?", (track_id,)
                ).fetchone():
                    self.respond(409, {"error": "track exists"})
                    return
                conn.execute(
                    "INSERT INTO tracks (id, owner, title, audio, private) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (track_id, jockey, body["title"], body["audio"], int(private)),
                )
            self.respond(201, {"id": track_id})
            return
        self.respond(404, {"error": "not found"})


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
        os.environ.get("HOST", "0.0.0.0"), 8000, os.environ.get("DB_PATH", "/data/jukebox.db")
    )
    server.serve_forever()
