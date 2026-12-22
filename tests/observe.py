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
    @patch.object(obs, "command", fixture)
    def test_only_counters_are_exported(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(obs, "STATE", Path(tmp)):
            directory = Path(tmp, "6789")
            directory.mkdir()
            report = directory / "test.json"
            report.write_text("privatecontent")
            (directory / "skip.tmp").write_text("uncommitted")
            os.utime(report, (time.time() - 91, time.time() - 91))
            row, end, previous = obs.sample(int(time.time()) - 60, None)
            self.assertEqual(row["pending"]["files"], 1)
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
