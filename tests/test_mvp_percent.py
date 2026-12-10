# SPDX-License-Identifier: Apache-2.0
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools/mvp_percent.py"
FIXTURE = ROOT / "tests/fixtures/mvp_issues.json"


class MvpPercentTests(unittest.TestCase):
    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *map(str, args)],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def test_counts_and_epic_itself(self):
        result = self.run_script(FIXTURE)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Epic #1: 1/2 (50%)", result.stdout)
        self.assertIn("Extra issues: 1/1 (100%)", result.stdout)
        self.assertIn("Total: 2/3 (66%)", result.stdout)

    def test_epic_line_membership_and_union(self):
        issues = [
            {"number": 10, "state": "CLOSED", "body": "Epic: #1 (stage 1)\nEpic: #6"},
            {"number": 11, "state": "OPEN", "body": "Part of Epic: #1"},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "issues.json"
            path.write_text(json.dumps(issues))
            result = self.run_script(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Epic #1: 1/1 (100%)", result.stdout)
        self.assertIn("Epic #6: 1/1 (100%)", result.stdout)
        self.assertIn("Total: 1/1 (100%)", result.stdout)

    def test_rejects_unsafe_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "input.json"
            for content in (
                " " * (16 * 1024 * 1024 + 1)
                + '[{"number":1,"state":"OPEN","body":""}]',
                '[{"number":1,"state":"OPEN","body":"","x":{"a":1,"a":2}}]',
                '[{"number":1,"state":"OPEN","body":"","x":NaN}]',
                '[{"number":1,"state":"OPEN","body":"","x":Infinity}]',
            ):
                with self.subTest(content=content[:40]):
                    path.write_text(content)
                    result = self.run_script(path)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(len(result.stderr.splitlines()), 1)
                    self.assertNotIn("Traceback", result.stderr)
            path.write_text('[ {"number":1,"state":"OPEN","body":""} ]')
            link = root / "link"
            link.symlink_to(path)
            targets = [link, root]
            if hasattr(os, "mkfifo"):
                fifo = root / "fifo"
                os.mkfifo(fifo)
                targets.append(fifo)
            for target in targets:
                with self.subTest(target=target.name):
                    result = self.run_script(target)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(len(result.stderr.splitlines()), 1)
                    self.assertNotIn("Traceback", result.stderr)
                    if target != link:
                        self.assertIn("input must be a regular file", result.stderr)

    def test_config_and_invalid_inputs(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_text(json.dumps({"epics": [2], "extra_issues": [3]}))
            result = self.run_script(FIXTURE, path)
            self.assertIn("Total: 2/2 (100%)", result.stdout)
            for content in ("[", "[]"):
                path.write_text(content)
                result = self.run_script(path)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
            result = self.run_script(path / "missing")
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(result.stderr)
