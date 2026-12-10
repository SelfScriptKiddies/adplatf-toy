import os
import secrets
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from _lib import PORT, Failure, login_from_flag, object_id, request, run

PROBE_JOCKEY = "probe"
PROBE_PASSWORD = "probe-password"


def check(base, flag):
    status, _ = request(base, "GET", "/healthz")
    if status != 200:
        raise Failure("MUMBLE", f"healthz answered {status}")
    token = probe_token(base)
    track_id = object_id(secrets.token_hex(13), "probe")[:26]
    status, _ = request(base, "POST", "/api/tracks",
                        {"id": track_id, "title": "probe", "audio": "probe",
                         "private": True},
                        headers={"X-Session": token})
    if status not in (201, 409):
        raise Failure("MUMBLE", f"track creation answered {status}")
    status, _ = request(base, "GET", f"/api/tracks/{track_id}",
                        headers={"X-Session": token})
    if status != 200:
        raise Failure("MUMBLE", f"reading the track answered {status}")
    return "UP", "jukebox is up", None


def push(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "push needs a flag")
    jockey, password = login_from_flag(flag)
    code, _ = request(base, "POST", "/api/jockeys",
                      {"jockey": jockey, "password": password})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"jockey creation answered {code}")
    token = sign_in(base, jockey, password)
    track_id = object_id(flag, "track")[:26]
    code, _ = request(base, "POST", "/api/tracks",
                      {"id": track_id, "title": "flag", "audio": flag,
                       "private": True},
                      headers={"X-Session": token})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"track creation answered {code}")
    return "UP", "pushed a track", {"track": track_id, "jockey": jockey}


def pull(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "pull needs a flag")
    jockey, password = login_from_flag(flag)
    code, body = request(base, "POST", "/api/session",
                         {"jockey": jockey, "password": password})
    if code == 401:
        return "CORRUPT", "the jockey of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    token = body["token"]
    track_id = object_id(flag, "track")[:26]
    code, body = request(base, "GET", f"/api/tracks/{track_id}",
                         headers={"X-Session": token})
    if code == 404:
        return "CORRUPT", "the track of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"reading the track answered {code}")
    if body.get("audio") != flag:
        return "CORRUPT", "the track holds another flag", None
    return "UP", "pulled the flag back", {"track": track_id, "jockey": jockey}


def probe_token(base):
    # The probe jockey is created on the first check, later checks reuse it.
    code, _ = request(base, "POST", "/api/jockeys",
                      {"jockey": PROBE_JOCKEY, "password": PROBE_PASSWORD})
    if code not in (201, 409):
        raise Failure("MUMBLE", f"probe jockey creation answered {code}")
    return sign_in(base, PROBE_JOCKEY, PROBE_PASSWORD)


def sign_in(base, jockey, password):
    code, body = request(base, "POST", "/api/session",
                         {"jockey": jockey, "password": password})
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    return body["token"]


if __name__ == "__main__":
    run(sys.argv[1:], PORT, check, push, pull)
