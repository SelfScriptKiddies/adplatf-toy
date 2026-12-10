import json
import re
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import attack_data, blocking_proxy, checker, sploit, start_app

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "checkers"))
from _lib import login_from_flag

SERVICE = "meter"
TEAM = "10.77.1.241"
CHECK = ["check", "redis-host", "redis-pass", TEAM]
PUSH = ["push", "redis-host", "redis-pass", TEAM, "A" * 31 + "="]
PULL = ["pull", "redis-host", "redis-pass", TEAM, "A" * 31 + "="]
FLAG = re.compile(r"^[A-Z0-9]{31}=$")


class MeterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.server = start_app(SERVICE, self.tmp.name)
        self.addCleanup(self.server.stop)

    def test_check_is_up(self):
        data = checker(SERVICE, *CHECK, port=self.server.port)
        self.assertEqual(data["status"], "UP")
        self.assertIn("attackData", data)

    def test_check_on_closed_port_is_down(self):
        self.server.stop()
        data = checker(SERVICE, *CHECK, port=self.server.port)
        self.assertEqual(data["status"], "DOWN")

    def test_check_on_server_error_is_mumble(self):
        self.server.fail = True
        data = checker(SERVICE, *CHECK, port=self.server.port)
        self.assertEqual(data["status"], "MUMBLE")

    def test_push_is_up_and_returns_attack_data(self):
        data = checker(SERVICE, *PUSH, port=self.server.port)
        self.assertEqual(data["status"], "UP")
        attack = data["attackData"]
        self.assertIsInstance(attack, dict)
        self.assertEqual(set(attack), {"reading_id", "receipt_id"})
        self.assertIsInstance(attack["reading_id"], int)
        self.assertIsInstance(attack["receipt_id"], int)

    def test_push_twice_is_up(self):
        first = checker(SERVICE, *PUSH, port=self.server.port)
        self.assertEqual(first["status"], "UP")
        second = checker(SERVICE, *PUSH, port=self.server.port)
        self.assertEqual(second["status"], "UP")
        self.assertEqual(first["attackData"], second["attackData"])

    def test_pull_is_up(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        pulled = checker(SERVICE, *PULL, port=self.server.port)
        self.assertEqual(pulled["status"], "UP")
        self.assertEqual(pulled["attackData"], pushed["attackData"])

    def test_pull_reads_as_the_owner(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        port, stop = blocking_proxy(self.server, "/api/receipts/")
        self.addCleanup(stop)
        pulled = checker(SERVICE, *PULL, port=port)
        self.assertEqual(pulled["status"], "UP")
        self.assertEqual(pulled["attackData"], pushed["attackData"])

    def test_pull_without_the_flag_object_is_corrupt(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        db = self.server.app.storage.db_path
        with self.server.app.storage.connect() as conn:
            conn.execute(
                "DELETE FROM readings WHERE reading_id = ?",
                (pushed["attackData"]["reading_id"],),
            )
            conn.commit()
        pulled = checker(SERVICE, *PULL, port=self.server.port)
        self.assertEqual(pulled["status"], "CORRUPT")

    def test_pull_without_the_user_is_corrupt(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        account, _ = login_from_flag("A" * 31 + "=")
        with self.server.app.storage.connect() as conn:
            conn.execute(
                "DELETE FROM accounts WHERE account = ?",
                (account,),
            )
            conn.commit()
        pulled = checker(SERVICE, *PULL, port=self.server.port)
        self.assertEqual(pulled["status"], "CORRUPT")

    def test_two_live_flags_coexist(self):
        flag_a = "A" * 31 + "="
        flag_b = "B" * 31 + "="
        push_a = checker(SERVICE, "push", "h", "p", "10.77.1.241", flag_a, port=self.server.port)
        push_b = checker(SERVICE, "push", "h", "p", "10.77.1.241", flag_b, port=self.server.port)
        self.assertEqual(push_a["status"], "UP")
        self.assertEqual(push_b["status"], "UP")
        pull_a = checker(SERVICE, "pull", "h", "p", "10.77.1.241", flag_a, port=self.server.port)
        pull_b = checker(SERVICE, "pull", "h", "p", "10.77.1.241", flag_b, port=self.server.port)
        self.assertEqual(pull_a["status"], "UP")
        self.assertEqual(pull_b["status"], "UP")
        self.assertNotEqual(push_a["attackData"]["reading_id"],
                            push_b["attackData"]["reading_id"])

    def test_sploit_steals_the_flag(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        url, stop = attack_data({SERVICE: {"127.0.0.1": [pushed["attackData"]]}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, ["127.0.0.1", "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        flags = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertTrue(flags)
        for flag in flags:
            self.assertRegex(flag, FLAG)

    def test_sploit_ignores_other_victims(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        url, stop = attack_data({SERVICE: {"127.0.0.2": [pushed["attackData"]]}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, ["127.0.0.1", "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")

    def test_sploit_skips_malformed_records(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        records = [
            "not-a-record",
            {"reading_id": "nope"},
            pushed["attackData"],
        ]
        url, stop = attack_data({SERVICE: {"127.0.0.1": records}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, ["127.0.0.1", "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, FLAG)

    def test_checker_exits_zero_with_one_json_object(self):
        self.server.stop()
        data = checker(SERVICE, *CHECK, port=self.server.port)
        self.assertEqual(set(data), {"status", "output", "attackData"})
        self.assertEqual(data["status"], "DOWN")

    def test_check_uses_only_the_team_address(self):
        up = checker(SERVICE, *CHECK, port=self.server.port)
        self.assertEqual(up["status"], "UP")
        argv = ["check", "redis-host", "redis-pass", "127.0.0.2"]
        import os
        env = dict(os.environ)
        env["ADPLATF_SERVICE_PORT"] = str(self.server.port)
        import subprocess
        proc = subprocess.run(
            [sys.executable, "checkers/meter/checker.py", *argv],
            capture_output=True, text=True, cwd=str(Path(__file__).resolve().parents[1]),
            env=env, timeout=60,
        )
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["status"], "DOWN")

    def test_sploit_uses_the_victim_address(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        url, stop = attack_data({SERVICE: {"127.0.0.2": [pushed["attackData"]]}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, ["127.0.0.2", "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")
        self.assertNotIn("Traceback", proc.stderr)

    def test_victim_password_is_not_the_record_id(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        attack = pushed["attackData"]
        # The attack data shows no account name, so the login comes from
        # the same derivation the checker uses and the public id is the
        # only password candidate.
        account, _ = login_from_flag("A" * 31 + "=")
        body = json.dumps({
            "account": account,
            "password": attack["reading_id"],
        }).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.server.port}/api/session",
            data=body, method="POST",
        )
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                status = resp.status
        except urllib.error.HTTPError as err:
            status = err.code
        self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
