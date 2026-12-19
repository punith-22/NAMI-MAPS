"""Offline regression tests. None of the host outcomes use a real network."""
import io
import json
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import nami
from modules.console import console
from modules.dashboard import render_report
from modules.output import normal
from modules.status import status


class StatusTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.report = self.root / "desk report.json"

    def simulate(self, outcomes, skip=False):
        """Exercise file writing with fixed outcomes, without actually running ping."""
        xml = self.root / "records.xml"
        log = self.root / "text.txt"
        args = ["nami.py", ",".join(outcomes), "-sn", "-v", "-oJ", str(self.report),
                "-oX", str(xml), "-oN", str(log)]
        if skip:
            args.append("-Pn")

        def fake_ping(command, **kwargs):
            result = outcomes[command[-1]]
            if isinstance(result, Exception):
                raise result
            return subprocess.CompletedProcess(command, result)

        with patch("sys.argv", args), patch("subprocess.run", side_effect=fake_ping) as ping, \
                patch("socket.gethostbyaddr", return_value=("desk", [], [])) as lookup, \
                patch.object(nami, "scan_ports", side_effect=AssertionError("unexpected work")), \
                patch.object(nami, "scan_target", wraps=nami.scan_target) as followup, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(nami.main(), 0)
        self.assertEqual(ping.call_count, 0 if skip else len(outcomes))
        successes = [ip for ip, result in outcomes.items() if skip or result == 0]
        self.assertEqual([c.args[0] for c in followup.call_args_list], successes)
        self.assertEqual(lookup.call_count, len(successes))
        rows = json.loads(self.report.read_text(encoding="utf-8"))
        nodes = ET.parse(xml).findall("host")
        self.assertEqual([(r["host"], r["state"], r["reason"]) for r in rows],
                         [(e.get("address"), e.get("status"), e.get("reason")) for e in nodes])
        self.assertEqual(len(rows), len(outcomes))
        self.assertIn(log.read_text(encoding="utf-8"), out.getvalue())
        for row in rows:
            self.assertIn(status(row)[1], log.read_text(encoding="utf-8"))
            self.assertIn(status(row)[1], render_report(rows, color=False))
        return {r["host"]: r for r in rows}

    def test_no_reply_still_writes_reports(self):
        rows = self.simulate({"192.0.2.8": 1})
        row = rows["192.0.2.8"]
        self.assertEqual(row["reason"], "no-reply")
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(row["ports"], [])
        self.assertIsNone(row["latency_ms"])
        self.assertNotIn("down", normal([row], True))
        self.assertNotIn("SERVICE / VERSION", render_report([row]))

    def test_errors_are_distinct_from_missing_replies(self):
        cases = [
            (FileNotFoundError(), "ping-missing"), (PermissionError(), "ping-denied"),
            (OSError(), "ping-error"), (subprocess.TimeoutExpired("ping", 2), "ping-timeout"),
            (2, "ping-error"),
        ]
        for outcome, reason in cases:
            with self.subTest(reason=reason):
                rows = self.simulate({"192.0.2.3": outcome})
                self.assertEqual(rows["192.0.2.3"]["reason"], reason)
                self.assertEqual(rows["192.0.2.3"]["state"], "unknown")

    def test_mixed_records_keep_historical_check_results(self):
        rows = self.simulate({"192.0.2.2": 1, "192.0.2.4": 0, "192.0.2.1": 2})
        self.assertEqual(status(rows["192.0.2.4"])[1], "Ping succeeded")
        self.assertEqual(status(rows["192.0.2.2"])[1], "Unconfirmed")
        self.assertEqual(status(rows["192.0.2.1"])[1], "Check failed")

    def test_skipped_check_does_not_claim_up(self):
        row = self.simulate({"192.0.2.1": 0}, skip=True)["192.0.2.1"]
        self.assertEqual(row["state"], "unknown")
        self.assertEqual(status(row)[1], "Unchecked")

    def test_legacy_labels_and_empty_records(self):
        self.assertEqual(status({"up": True})[1], "Reported up")
        self.assertEqual(status({"up": False})[1], "Reported down")
        self.assertEqual(status({"state": "unknown", "up": True})[1], "Unconfirmed")
        self.assertEqual(status({"ports": []})[1], "Unconfirmed")
        self.assertEqual(status({"state": "up", "reason": "discovery-skipped"})[1], "Unchecked")

    def run_console(self, args, code=0, stdin=""):
        with patch("sys.stdin", io.StringIO(stdin)), redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()) as err, \
                patch("socket.gethostbyname", side_effect=AssertionError("unexpected resolution")), \
                patch("subprocess.run", side_effect=AssertionError("unexpected process")), \
                patch("socket.socket", side_effect=AssertionError("unexpected socket")):
            self.assertEqual(console(args), code)
        return out.getvalue() + err.getvalue()

    def test_check_in_is_local_timestamped_and_never_overwrites(self):
        with patch("socket.gethostname", return_value="my-test-device"):
            self.run_console(["here", "save", str(self.report)])
        row = json.loads(self.report.read_text(encoding="utf-8"))[0]
        self.assertIsNotNone(datetime.fromisoformat(row["observed_at"]).tzinfo)
        self.assertEqual(row["host"], "my-test-device")
        self.assertEqual(row["ports"], [])
        self.run_console(["here", "save", str(self.report)], code=2)
        self.assertEqual(json.loads(self.report.read_text(encoding="utf-8")), [row])
        text = self.run_console(["why", "my-test-device", "in", str(self.report)])
        self.assertIn(row["observed_at"], text)
        self.assertNotIn("Running here", text)

    def test_interactive_help_and_retention_after_bad_file(self):
        self.report.write_text("{", encoding="utf-8")
        out = self.run_console([], stdin=f'demo\nread "{self.report}"\nwhy 2\nquit\n')
        self.assertIn("device may still be on", out)
        self.assertIn("Sample data", out)

    def test_one_shot_why_from_sample(self):
        text = self.run_console(["why", "2", "in", "demo"])
        self.assertIn("Unconfirmed", text)
        self.assertIn("192.0.2.11", text)

    def test_bad_input_and_missing_rows_fail_clearly(self):
        self.assertIn("Unknown command", self.run_console(["misspelt"], 2))
        for obj in ({}, [None], [{"host": "desk", "ports": 8}]):
            self.report.write_text(json.dumps(obj), encoding="utf-8")
            self.run_console(["read", str(self.report)], 2)
        self.report.write_text("[]", encoding="utf-8")
        self.assertIn("Empty report", self.run_console(["read", str(self.report)]))
        self.assertIn("missing entry", self.run_console(["why", "2", "in", str(self.report)], 2))

    def test_saved_names_cannot_control_terminal(self):
        self.report.write_text(json.dumps({"hosts": [{"host": "pc\x1b[2J\n", "ports": []}]}))
        self.assertNotIn("\x1b", self.run_console(["read", str(self.report)]))


if __name__ == "__main__":
    unittest.main()
