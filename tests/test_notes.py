import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import attack_data, checker, free_port, sploit, start_app

ROOT = Path(__file__).resolve().parents[1]
RECORD = re.compile(r"^[0-9a-f]{16}$")
FLAG = re.compile(r"^[A-Z0-9]{30}=$")

SERVICE = "notes"
TEAM = "10.77.1.241"
CHECK = ["check", "redis-host", "redis-pass", TEAM]
PUSH = ["push", "redis-host", "redis-pass", TEAM, "A" * 30 + "="]
PULL = ["pull", "redis-host", "redis-pass", TEAM, "A" * 30 + "="]


class NotesTests(unittest.TestCase):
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
        self.assertEqual(set(attack), {"user", "record"})
        self.assertRegex(attack["record"], RECORD)
        self.assertTrue(attack["user"])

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

    def test_pull_without_the_flag_object_is_corrupt(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        db = self.server.app.storage.db_path
        with self.server.app.storage.connect() as conn:
            conn.execute(
                "DELETE FROM records WHERE id = ?", (pushed["attackData"]["record"],)
            )
            conn.commit()
        pulled = checker(SERVICE, *PULL, port=self.server.port)
        self.assertEqual(pulled["status"], "CORRUPT")

    def test_two_live_flags_coexist(self):
        flag_a = "A" * 30 + "="
        flag_b = "B" * 30 + "="
        push_a = checker(SERVICE, "push", "h", "p", "10.77.1.241", flag_a, port=self.server.port)
        push_b = checker(SERVICE, "push", "h", "p", "10.77.1.241", flag_b, port=self.server.port)
        self.assertEqual(push_a["status"], "UP")
        self.assertEqual(push_b["status"], "UP")
        pull_a = checker(SERVICE, "pull", "h", "p", "10.77.1.241", flag_a, port=self.server.port)
        pull_b = checker(SERVICE, "pull", "h", "p", "10.77.1.241", flag_b, port=self.server.port)
        self.assertEqual(pull_a["status"], "UP")
        self.assertEqual(pull_b["status"], "UP")
        self.assertNotEqual(push_a["attackData"]["record"], push_b["attackData"]["record"])

    def test_sploit_steals_the_flag(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        url, stop = attack_data({SERVICE: {"10.77.1.241": [pushed["attackData"]]}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, [TEAM, "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        flags = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertTrue(flags)
        for flag in flags:
            self.assertRegex(flag, FLAG)

    def test_sploit_ignores_other_victims(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        url, stop = attack_data({SERVICE: {"10.77.1.242": [pushed["attackData"]]}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, [TEAM, "--port", str(self.server.port)], url)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stdout, "")

    def test_sploit_skips_malformed_records(self):
        pushed = checker(SERVICE, *PUSH, port=self.server.port)
        records = [
            "not-a-record",
            {"user": "someone"},
            pushed["attackData"],
        ]
        url, stop = attack_data({SERVICE: {"10.77.1.241": records}})
        self.addCleanup(stop)
        proc = sploit(SERVICE, [TEAM, "--port", str(self.server.port)], url)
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


if __name__ == "__main__":
    unittest.main()