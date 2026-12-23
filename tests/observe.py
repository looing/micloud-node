"""Offline check of the opt-in diagnostic counters and redaction."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "deploy" / "micloud-observe.py"
spec = importlib.util.spec_from_file_location("observe", script)
obs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(obs)


def fixture(args):
    if args[0] == "systemctl":
        return f"LoadState=loaded\nActiveState=active\nNRestarts=3\nMainPID={os.getpid()}\n"
    assert args[0] == "journalctl"
    return """billing retry secret-id: operation timed out
configuration: 403 at https://masked.invalid/token
monitor disconnected: certificate invalid
report 1234: no space left on device
configuration applied, active landing nodes [6789]
unrecognized line from 198.51.100.2 user123
"""


class Observer(unittest.TestCase):
    def test_summary_deltas_gauges_and_redaction(self):
        lines = """WARN node=283 protocol=anytls window_s=30 auth_failed=19 denied=2
WARN node=283 protocol=anytls window_s=30 auth_failed=7
DEBUG node=283 protocol=anytls event=auth_failed
ACCESS node=283 protocol=anytls event=authenticated
INFO node=283 protocol=anytls window_s=30 active_connections=8 online_users=5 staged_up_bytes=100
INFO node=283 protocol=anytls window_s=30 active_connections=3 online_users=2 staged_up_bytes=11
WARN node=454 protocol=vless window_s=60 reality_forward=4 dns_failed=6 connect_timeout=7
ERROR node=454 protocol=vless window_s=60 accept_failed=2
WARN node=283 protocol=anytls window_s=30 denied=50 uuid=secret
WARN node=1 protocol=private window_s=60 denied=234
"""
        nodes = {}
        with patch.object(obs, "command", return_value=lines):
            counts = obs.errors(10, 70, nodes)
        self.assertEqual(counts, dict(auth_failed=26, denied=2, reality_forward=4, dns_failed=6,
                                      connect_timeout=7, accept_failed=2, other=2))
        self.assertEqual(nodes["283/anytls"], dict(auth_failed=26, denied=2, info_window_s=60,
                                                   active_connections=3, online_users=2, staged_up_bytes=111))
        self.assertNotIn("secret", json.dumps(nodes))
        self.assertEqual(len(nodes), 2)

    @patch.object(obs, "command", fixture)
    def test_only_counters_are_exported(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(obs, "STATE", Path(tmp)):
            directory = Path(tmp, "6789")
            directory.mkdir()
            report = directory / "test.json"
            report.write_text("privatecontent")
            (directory / "secret.hold").write_text("privatecontent")
            (directory / "skip.tmp").write_text("uncommitted")
            os.utime(report, (time.time() - 91, time.time() - 91))
            row, end, previous = obs.sample(int(time.time()) - 60, None)
            self.assertEqual(row["pending"]["files"], 1)
            self.assertEqual(row["pending"]["held"], 1)
            self.assertNotIn("secret.hold",json.dumps(row))
            self.assertGreaterEqual(row["pending"]["oldest_s"], 90)
            self.assertEqual(row["events"], dict(retry_timeout=1, config_http_403=1,
                             monitor_cert=1, disk_full=1, applied=1, other=1))
            for term in ("198.51.100", "user123", "secret", "masked", "privatecontent"):
                self.assertNotIn(term, json.dumps(row))
            report.unlink()
            second, _, _ = obs.sample(end - 1, previous)
            self.assertEqual(second["pending"]["files"], 0)
            if sys.platform == "linux":
                self.assertGreater(row["open_fds"], 0)
                self.assertGreater(row["rss_kib"], 0)
                self.assertIsNotNone(second["cpu_pct_one_core"])
                self.assertEqual(second["restarts"], 3)


if __name__ == "__main__":
    unittest.main()
