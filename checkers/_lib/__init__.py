import hashlib
import hmac
import json
import os
import urllib.error
import urllib.request

KEY = b"adplatf-toy-checkers"


def service_port(default):
    # The checker command line carries no port, so the port is the only
    # environment input, used by the tests to point the checker at a free port.
    return int(os.environ.get("ADPLATF_SERVICE_PORT", str(default)))


class Failure(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def object_id(flag, purpose):
    digest = hmac.new(KEY, f"{purpose}:{flag}".encode(), hashlib.sha256).hexdigest()
    return digest


def login_from_flag(flag):
    digest = object_id(flag, "login")
    return f"user-{digest[:16]}", digest[16:32]


def request(base, method, path, body=None, headers=None, timeout=5):
    url = base.rstrip("/") + path
    data = None
    if body is not None:
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for name, value in (headers or {}).items():
        req.add_header(name, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, _parse(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _parse(err.read())
    except (urllib.error.URLError, OSError) as err:
        raise Failure("DOWN", f"{base} unreachable: {err}")


def _parse(raw):
    text = raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(text)
    except ValueError:
        raise Failure("MUMBLE", "the service answered non JSON text")
    if not isinstance(parsed, dict):
        raise Failure("MUMBLE", "the service answered non JSON object")
    return parsed


def run(argv, port, check, push, pull):
    handlers = {"check": check, "push": push, "pull": pull}
    if len(argv) < 1 or argv[0] not in handlers:
        emit("CHECKER_ERROR", "usage: check|push|pull <redis host> <redis password> "
             "<team address> [<flag>]", None)
        return
    if len(argv) < 4:
        emit("CHECKER_ERROR", "missing redis host, password or team address", None)
        return
    if argv[0] in ("push", "pull") and len(argv) < 5:
        emit("CHECKER_ERROR", f"{argv[0]} needs a flag", None)
        return
    base = f"http://{argv[3]}:{port}"
    flag = argv[4] if len(argv) > 4 else None
    try:
        status, output, attack = handlers[argv[0]](base, flag)
    except Failure as err:
        emit(err.status, err.message, None)
        return
    except Exception as err:
        emit("CHECKER_ERROR", f"{type(err).__name__}: {err}", None)
        return
    emit(status, output, attack)


def emit(status, output, attack):
    print(json.dumps({
        "status": status,
        "output": str(output),
        "attackData": attack,
    }))