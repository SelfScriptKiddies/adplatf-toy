import importlib.util
import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ("notes", "jukebox", "meter")


def compose_port(service):
    text = (ROOT / "services" / service / "compose.yml").read_text(encoding="utf-8")
    match = re.search(r'"(\d+):(\d+)"', text)
    if not match:
        raise AssertionError(f"compose of {service} publishes no host port")
    return int(match.group(1))


def checker_port(service):
    script = ROOT / "checkers" / service / "checker.py"
    saved = os.environ.pop("ADPLATF_SERVICE_PORT", None)
    try:
        spec = importlib.util.spec_from_file_location(
            f"adplatf_toy_{service}_checker", script
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        if saved is not None:
            os.environ["ADPLATF_SERVICE_PORT"] = saved
    return module.PORT


def sploit_port(service):
    source = (ROOT / "sploits" / service / "sploit.py").read_text(encoding="utf-8")
    match = re.search(r"^\s*port = (\d+)\s*$", source, re.MULTILINE)
    if not match:
        raise AssertionError(f"sploit of {service} sets no default port")
    return int(match.group(1))


class PortsTests(unittest.TestCase):
    def test_service_agrees_on_one_port(self):
        for service in SERVICES:
            with self.subTest(service=service):
                ports = {
                    "compose": compose_port(service),
                    "checker": checker_port(service),
                    "sploit": sploit_port(service),
                }
                self.assertEqual(len(set(ports.values())), 1, ports)


if __name__ == "__main__":
    unittest.main()
