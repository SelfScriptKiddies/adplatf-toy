import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from _lib import PORT, Failure, login_from_flag, object_id, request, run

PROBE_ACCOUNT = "probe"
PROBE_PASSWORD = "probe-password"


def reading_id(flag):
    # The id derives from the flag alone so a repeated push and a later
    # pull reach the same reading with no stored state.
    return int(object_id(flag, "reading")[:8], 16) % 1_000_000_000 + 1


def check(base, flag):
    status, _ = request(base, "GET", "/healthz")
    if status != 200:
        raise Failure("MUMBLE", f"healthz answered {status}")
    token = probe_token(base)
    status, body = request(base, "POST", "/api/readings",
                           {"value": 42, "secret": "probe"},
                           headers={"X-Session": token})
    if status != 201:
        raise Failure("MUMBLE", f"reading creation answered {status}")
    status, _ = request(base, "GET", f"/api/readings/{body['reading_id']}",
                        headers={"X-Session": token})
    if status != 200:
        raise Failure("MUMBLE", f"reading the reading answered {status}")
    status, _ = request(base, "GET", f"/api/receipts/{body['receipt_id']}",
                        headers={"X-Session": token})
    if status != 200:
        raise Failure("MUMBLE", f"the receipt answered {status}")
    return "UP", "meter is up", None


def push(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "push needs a flag")
    account, password = login_from_flag(flag)
    code, _ = request(base, "POST", "/api/accounts",
                      {"account": account, "password": password})
    if code == 409:
        pass
    elif code != 201:
        raise Failure("MUMBLE", f"account creation answered {code}")
    token = sign_in(base, account, password)
    reading = reading_id(flag)
    code, body = request(base, "POST", "/api/readings",
                         {"reading_id": reading, "value": 1, "secret": flag},
                         headers={"X-Session": token})
    if code not in (201, 409):
        raise Failure("MUMBLE", f"reading creation answered {code}")
    return "UP", "pushed a reading", {"reading_id": reading,
                                      "receipt_id": reading}


def pull(base, flag):
    if not flag:
        raise Failure("CHECKER_ERROR", "pull needs a flag")
    account, password = login_from_flag(flag)
    code, body = request(base, "POST", "/api/session",
                         {"account": account, "password": password})
    if code == 401:
        return "CORRUPT", "the account of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    token = body["token"]
    reading = reading_id(flag)
    # Pull finds the reading of the flag through the vulnerability: the
    # receipt is looked up by number with no owner check.
    code, body = request(base, "GET", f"/api/receipts/{reading}",
                         headers={"X-Session": token})
    if code == 404:
        return "CORRUPT", "the reading of the flag is gone", None
    if code != 200:
        raise Failure("MUMBLE", f"the receipt answered {code}")
    if body.get("secret") != flag:
        return "CORRUPT", "the reading holds another flag", None
    return "UP", "pulled the flag back", {"reading_id": reading,
                                          "receipt_id": reading}


def probe_token(base):
    # The probe account is created on the first check, later checks reuse it.
    code, _ = request(base, "POST", "/api/accounts",
                      {"account": PROBE_ACCOUNT, "password": PROBE_PASSWORD})
    if code not in (201, 409):
        raise Failure("MUMBLE", f"probe account creation answered {code}")
    return sign_in(base, PROBE_ACCOUNT, PROBE_PASSWORD)


def sign_in(base, account, password):
    code, body = request(base, "POST", "/api/session",
                         {"account": account, "password": password})
    if code != 200:
        raise Failure("MUMBLE", f"sign in answered {code}")
    return body["token"]


if __name__ == "__main__":
    run(sys.argv[1:], PORT, check, push, pull)
