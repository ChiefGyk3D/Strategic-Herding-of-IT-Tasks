# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_export_warning_limit(self):
        at_limit = self.run_script(FIXTURE, "--warning-limit", "4")
        self.assertNotEqual(at_limit.returncode, 0)
        self.assertEqual(len(at_limit.stderr.splitlines()), 1)
        self.assertIn("limit", at_limit.stderr)
        below_limit = self.run_script(FIXTURE, "--warning-limit", "5")
        self.assertEqual(below_limit.returncode, 0, below_limit.stderr)

    def test_path_components_and_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested = root / "real" / "deep"
            nested.mkdir(parents=True)
            issue = nested / "issues.json"
            issue.write_text(FIXTURE.read_text())
            config = nested / "config.json"
            config.write_text(json.dumps({"epics": [1], "extra_issues": []}))
            alias = root / "alias"
            alias.symlink_to(root / "real", target_is_directory=True)
            middle = root / "real" / "alias"
            middle.symlink_to(nested, target_is_directory=True)
            final = nested / "link.json"
            final.symlink_to(issue)
            self.assertEqual(self.run_script(issue, config).returncode, 0)
            for path in (alias / "deep" / "issues.json", middle / "issues.json", final):
                with self.subTest(path=path):
                    self.assertNotEqual(self.run_script(path).returncode, 0)
            self.assertNotEqual(
                self.run_script(issue, alias / "deep" / "config.json").returncode, 0
            )

    def test_swap_between_lstat_and_open_is_refused(self):
        spec = importlib.util.spec_from_file_location("mvp_percent", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "issues.json"
            replacement = Path(directory) / "replacement.json"
            path.write_text(FIXTURE.read_text())
            replacement.write_text(FIXTURE.read_text())
            real_open = module.os.open

            def swap_then_open(*args, **kwargs):
                os.replace(replacement, path)
                return real_open(*args, **kwargs)

            with (
                patch.object(module.os, "open", side_effect=swap_then_open),
                self.assertRaises(ValueError),
            ):
                module.read_json(str(path))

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
