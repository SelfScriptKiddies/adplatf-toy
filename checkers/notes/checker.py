import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from _lib import Failure, login_from_flag, request, run

HOST = os.environ.get("ADPLATF_SERVICE_HOST", "127.0.0.1")
DEFAULT_PORT = os.environ.get("ADPLATF_SERVICE_PORT", "18001")


def base(port=None):
    return f"http://{HOST}:{port or DEFAULT_PORT}"


def check(*args):
    status, body = request(base(), "GET", "/healthz")
    if status != 200:
        raise Failure("MUMBLE", f"healthz answered {status}")
    return "UP", "notes is up", None


def push(*args):
    flag = args[3] if len(args) > 3 else None
    if not flag:
        raise Failure("CHECKER_ERROR", "push needs a flag")
    username, password = login_from_flag(flag)
    code, _ = request(base(), "POST", "/api/users",
                      {"username": username, "password": password})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"user creation answered {code}")
    token = sign_in(username, password)
    record_id = login_from_flag(flag)[1][:16]
    code, body = request(base(), "POST", "/api/records",
                         {"id": record_id, "text": flag},
                         headers={"X-Session": token})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"record creation answered {code}")
    return "UP", "pushed a note", {"user": username, "record": record_id}


def pull(*args):
    flag = args[3] if len(args) > 3 else None
    if not flag:
        raise Failure("CHECKER_ERROR", "pull needs a flag")
    username, password = login_from_flag(flag)
    token = sign_in(username, password)
    record_id = login_from_flag(flag)[1][:16]
    code, body = request(base(), "GET", f"/api/records/{record_id}",
                         headers={"X-Session": token})
    if code == 404:
        return "CORRUPT", "the record of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"reading the record answered {code}")
    if body.get("text") != flag:
        return "CORRUPT", "the record holds another flag", None
    return "UP", "pulled the flag back", {"user": username, "record": record_id}


def sign_in(username, password):
    code, body = request(base(), "POST", "/api/session",
                         {"username": username, "password": password})
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    return body["token"]


if __name__ == "__main__":
    run(sys.argv[1:], 18001, check, push, pull)