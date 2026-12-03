import json
import os
import subprocess
import time
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

import _bootstrap  # noqa: F401
from test_config import GOOD

from shit import cli, config, project, quota
from shit.errors import ContractError


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "usage.json"
        self.fd = os.open(self.tmp.name, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.now = 1000000

    def write(self, used=25, capture=None, reset=None):
        self.path.write_text(json.dumps({"captured_at": self.now if capture is None else capture,
            "windows": [{"label": "weekly", "used_percent": used,
                         "resets_at": self.now + quota.WEEK / 2 if reset is None else reset}]}))

    def read(self):
        return quota.read(self.fd, str(self.path.relative_to(self.tmp.name)), now=self.now)

    def test_fresh_and_edges(self):
        self.write()
        result = self.read()
        self.assertEqual((result["mode"], result["used_percent"], result["elapsed_percent"], result["pace"]),
                         ("normal", 25, 50, .5))
        self.write(100)
        self.assertEqual(self.read()["mode"], "lockdown")
        self.write(0, reset=self.now + quota.WEEK)
        self.assertEqual(self.read()["reason"], "zero-elapsed")
        self.write(101)
        self.assertEqual(self.read()["reason"], "malformed")

    def test_failure_reasons(self):
        self.assertEqual(quota.read(self.fd, None)["reason"], "off")
        self.assertEqual(self.read()["reason"], "missing")
        self.write(capture=self.now - 1801)
        self.assertEqual(self.read()["reason"], "stale")
        self.path.write_text('{broken')
        self.assertEqual(self.read()["reason"], "malformed")
        self.path.write_text('{"windows": []}')
        self.assertEqual(self.read()["reason"], "no-weekly-row")
        self.path.unlink()
        self.path.symlink_to(Path(self.tmp.name) / "other")
        self.assertEqual(self.read()["reason"], "unreadable")
        self.path.unlink()
        self.path.write_bytes(b'x' * (quota.MAX_BYTES + 1))
        self.assertEqual(self.read()["reason"], "too-large")

    def test_row_limit(self):
        self.path.write_text(json.dumps({"windows": [{}] * (quota.MAX_ROWS + 1)}))
        self.assertEqual(self.read()["reason"], "too-large")

    def test_huge_integers_are_malformed(self):
        huge = 10 ** 400
        for field in ("used", "reset", "capture"):
            with self.subTest(field=field):
                self.write(**{field: huge})
                result = self.read()
                self.assertEqual((result["mode"], result["reason"]), ("unknown", "malformed"))

    def test_session_events(self):
        self.path = Path(self.tmp.name) / "events"
        self.path.mkdir()
        row = {"timestamp": self.now, "payload": {"type": "token_count", "rate_limits":
               {"secondary": {"used_percent": 50, "resets_at": self.now + quota.WEEK / 2}}}}
        nested = self.path / 'nested'
        nested.mkdir()
        (nested / 'events.jsonl').write_text(json.dumps(row) + '\n')
        self.assertEqual(self.read()["pace"], 1)

    def test_confined_paths(self):
        self.write()
        self.assertEqual(quota.read(self.fd, str(self.path))["reason"], "unreadable")
        self.assertEqual(quota.read(self.fd, "../usage.json")["reason"], "unreadable")
        (Path(self.tmp.name) / "link").symlink_to(Path(self.tmp.name), target_is_directory=True)
        self.assertEqual(quota.read(self.fd, "link/usage.json")["reason"], "unreadable")

    def test_cli(self):
        subprocess.run(["git", "init", "-q", self.tmp.name], check=True)
        project.Project.init(self.tmp.name).close()
        self.now = time.time()
        self.write()
        (Path(self.tmp.name) / "config.toml").write_text(GOOD + '\n[quota]\npath = "usage.json"\n')
        previous = os.getcwd()
        try:
            os.chdir(self.tmp.name)
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(cli.main(["quota"]), 0)
            self.assertEqual(json.loads(output.getvalue())["reason"], "ok")
        finally:
            os.chdir(previous)

    def test_config(self):
        cfg = config.parse(GOOD + '\n[quota]\npath = "usage.json"\nmax_age_seconds = 42\n')
        self.assertEqual(cfg['quota']['max_age_seconds'], 42)

    def test_invalid_quota_age_names_section(self):
        with self.assertRaisesRegex(ContractError, "quota: max_age_seconds"):
            config.parse(GOOD + "\n[quota]\nmax_age_seconds = -1\n")


if __name__ == '__main__':
    unittest.main()
