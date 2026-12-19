"""Command, local table and report round-trip tests. No live network required."""

import io
import json
import runpy
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from modules.local import local_ports


ROOT = Path(__file__).resolve().parent.parent


class NativeCommandTests(unittest.TestCase):
    def launch(self, *args, launcher="nami", code=0, stdin=""):
        with patch("sys.argv", [launcher, *args]), patch("sys.stdin", io.StringIO(stdin)), \
                redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err, \
                patch("socket.socket", side_effect=AssertionError("unexpected socket")), \
                patch("socket.gethostbyname", side_effect=AssertionError("unexpected DNS")), \
                patch("socket.getaddrinfo", side_effect=AssertionError("unexpected resolution")), \
                patch("subprocess.run", side_effect=AssertionError("unexpected process")), \
                self.assertRaises(SystemExit) as exit_info:
            runpy.run_path(str(ROOT / launcher), run_name="__main__")
        self.assertEqual(exit_info.exception.code, code, err.getvalue())
        return out.getvalue() + err.getvalue()

    def test_both_launchers_have_the_same_grammar(self):
        for args in (["help"], ["map", "demo"], ["why", "2", "in", "demo"],
                     ["ports", "studio", "in", "demo"]):
            with self.subTest(args=args):
                self.assertEqual(self.launch(*args), self.launch(*args, launcher="nami.py"))
        self.assertIn("https", self.launch("ports", "1", "in", "demo"))

    def test_legacy_flags_and_bare_targets_rejected_without_dispatch(self):
        old = ("-sT", "-sS", "-sV", "-sU", "-sn", "-Pn", "-p", "-T4",
               "-oJ", "-oN", "-oX", "--dashboard", "--verbose", "--ports")
        for launcher in ("nami", "nami.py"):
            for flag in old:
                with self.subTest(flag=flag, launcher=launcher):
                    self.assertIn("NAMI expects", self.launch(flag, "example.invalid",
                                                               launcher=launcher, code=2))
            for args in (["example.invalid"], ["map", "192.0.2.4"], ["map", "demo", "-v"],
                         ["map", "here", "save"], ["ports", "1"]):
                self.launch(*args, launcher=launcher, code=2)

    def test_prompt_can_read_save_reopen_and_explain(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "my report.json"
            screen = self.launch(stdin=f'map demo\nports 1\nsave "{path}"\nwhy 2\nquit\n')
            self.assertIn("https", screen)
            self.assertIn("Unconfirmed", screen)
            self.assertIn("Sample data", screen)
            self.assertEqual(len(json.loads(path.read_text())), 3)
            self.assertIn("https", self.launch("ports", "1", "in", str(path)))
            self.assertIn("Unconfirmed", self.launch("why", "desk", "in", str(path)))
            self.launch("map", "here", "save", str(path), code=2)
            self.assertEqual(len(json.loads(path.read_text())), 3)

    def test_local_port_table_and_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for table in ("tcp", "tcp6", "udp", "udp6"):
                (root / table).write_text("header\n0: 00000000:1F90 ignored 0A\n"
                                          "1: 00000000:01BB ignored 01\n"
                                          "2: 00000000:0035 ignored 07\n"
                                          "3: 00000000:INVALID ignored 07\n")
            ports, note = local_ports(root)
            self.assertEqual(note, "")
            self.assertEqual([(p["protocol"], p["port"], p["state"]) for p in ports],
                             [("tcp", 8080, "listening"), ("udp", 53, "bound")])
            file = root / "snapshot.json"
            with patch("modules.console.local_ports", return_value=(ports, note)):
                text = self.launch("map", "here", "save", str(file))
            self.assertIn("listening", text)
            self.assertIn("bound", text)
            self.assertIn("8080", self.launch("ports", "1", "in", str(file)))
            self.assertEqual(json.loads(file.read_text())[0]["ports"], ports)

    def test_missing_or_partial_tables_are_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIn("unavailable", local_ports(root)[1])
            (root / "tcp").write_text("header\n")
            ports, note = local_ports(root)
            self.assertIn("Partial", note)
            with patch("modules.console.local_ports", return_value=(ports, note)):
                self.assertIn(note, self.launch("map", "here"))

    def test_invalid_and_untrusted_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.json"
            for value in [0, 65536, True, None, "n/a"]:
                path.write_text(json.dumps([{"host": "demo", "ports": [{"port": value}]}]))
                self.assertIn("invalid port", self.launch("map", str(path), code=2))
            path.write_text(json.dumps([{"host": "pc", "ports": [{"port": "53",
                                         "service": "name\x1b[2J", "protocol": "udp"}]}]))
            self.assertNotIn("\x1b", self.launch("ports", "1", "in", str(path)))


if __name__ == "__main__":
    unittest.main()
