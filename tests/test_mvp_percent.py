# SPDX-License-Identifier: Apache-2.0
import json
import subprocess
import sys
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
