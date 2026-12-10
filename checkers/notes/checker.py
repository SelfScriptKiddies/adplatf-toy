import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from _lib import PORT, Failure, login_from_flag, object_id, request, run

PROBE_USER = "probe"
PROBE_PASSWORD = "probe-password"


def check(base, flag):
    status, _ = request(base, "GET", "/healthz")
    if status != 200:
        raise Failure("MUMBLE", f"healthz answered {status}")
    token = probe_token(base)
    record_id = object_id(secrets.token_hex(8), "probe")[:16]
    status, _ = request(base, "POST", "/api/records",
                        {"id": record_id, "text": "probe"},
                        headers={"X-Session": token})
    if status not in (201, 409):
        raise Failure("MUMBLE", f"record creation answered {status}")
    status, body = request(base, "GET", f"/api/records/{record_id}",
                           headers={"X-Session": token})
    if status != 200:
        raise Failure("MUMBLE", f"reading the record answered {status}")
    return "UP", "notes is up", None


def push(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "push needs a flag")
    username, password = login_from_flag(flag)
    code, _ = request(base, "POST", "/api/users",
                      {"username": username, "password": password})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"user creation answered {code}")
    token = sign_in(base, username, password)
    record_id = object_id(flag, "record")[:16]
    code, body = request(base, "POST", "/api/records",
                         {"id": record_id, "text": flag},
                         headers={"X-Session": token})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"record creation answered {code}")
    return "UP", "pushed a note", {"user": username, "record": record_id}


def pull(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "pull needs a flag")
    username, password = login_from_flag(flag)
    code, body = request(base, "POST", "/api/session",
                         {"username": username, "password": password})
    if code == 401:
        return "CORRUPT", "the user of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    token = body["token"]
    record_id = object_id(flag, "record")[:16]
    code, body = request(base, "GET", f"/api/records/{record_id}",
                         headers={"X-Session": token})
    if code == 404:
        return "CORRUPT", "the record of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"reading the record answered {code}")
    if body.get("text") != flag:
        return "CORRUPT", "the record holds another flag", None
    return "UP", "pulled the flag back", {"user": username, "record": record_id}


def probe_token(base):
    # The probe user is created on the first check, later checks reuse it.
    code, _ = request(base, "POST", "/api/users",
                      {"username": PROBE_USER, "password": PROBE_PASSWORD})
    if code not in (201, 409):
        raise Failure("MUMBLE", f"probe user creation answered {code}")
    return sign_in(base, PROBE_USER, PROBE_PASSWORD)


def sign_in(base, username, password):
    code, body = request(base, "POST", "/api/session",
                         {"username": username, "password": password})
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    return body["token"]


if __name__ == "__main__":
    run(sys.argv[1:], PORT, check, push, pull)