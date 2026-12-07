"""Integration checks for the optional external launcher."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = ROOT / "tools" / "shit-launch.py"


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=ROOT, prefix=".proof-001-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plan = {
            "format": 1,
            "adapter": "example",
            "argv": [sys.executable, "-c", "pass"],
            "environment": [],
            "cwd": str(self.root),
            "stdin": False,
            "stdin_bytes": 0,
            "stdin_text": None,
            "overrides": [],
            "timeout": 2,
        }

    def run_plan(self, plan=None):
        return subprocess.run(
            [sys.executable, str(LAUNCHER), "-"],
            input=json.dumps(plan or self.plan),
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )

    def test_invalid_plans(self):
        for key, value in [
            ("format", 2),
            ("argv", ["bad\0arg"]),
            ("cwd", "relative"),
            ("timeout", True),
            ("environment", "PATH"),
        ]:
            plan = dict(self.plan, **{key: value})
            with self.subTest(key=key):
                self.assertEqual(self.run_plan(plan).returncode, 2)

    def test_execution_and_output_cap(self):
        self.plan["argv"] = [
            sys.executable,
            "-c",
            'import sys; sys.stdout.write("x"*300000)',
        ]
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(result.stdout)
        self.assertTrue(record["stdout_truncated"])
        self.assertNotIn("xxxx", result.stdout)

    def test_input_environment_and_arguments(self):
        target = self.root / "result.json"
        helper = self.root / "child.py"
        helper.write_text(
            'import json,os,sys\nopen(sys.argv[1],"w").write(json.dumps([sys.argv[2:],sys.stdin.read(),sorted(os.environ)]))\n'
        )
        args = ["-x", "$(bad)", "a\nb", "'quote'"]
        self.plan.update(
            argv=[sys.executable, str(helper), str(target), *args],
            stdin=True,
            stdin_bytes=4,
            stdin_text="text",
            environment=["PATH"],
        )
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        actual = json.loads(target.read_text())
        self.assertEqual(actual[:2], [args, "text"])
        self.assertNotIn("HOME", actual[2])

    def test_symlink_plan_refused(self):
        source = self.root / "plan"
        source.write_text(json.dumps(self.plan))
        source.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(source)
        result = subprocess.run(
            [sys.executable, str(LAUNCHER), str(link)], capture_output=True, check=False
        )
        self.assertEqual(result.returncode, 2)

    def test_timeout_kills_grandchild(self):
        marker = self.root / "late"
        helper = self.root / "child.py"
        helper.write_text(
            'import subprocess,sys,time\nsubprocess.Popen([sys.executable,"-c",sys.argv[1]])\ntime.sleep(20)\n'
        )
        code = (
            "import time,pathlib; time.sleep(3); pathlib.Path("
            + repr(str(marker))
            + ').write_text("alive")'
        )
        self.plan.update(argv=[sys.executable, str(helper), code], timeout=1)
        result = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout)["timed_out"])
        import time

        time.sleep(3)
        self.assertFalse(marker.exists())

    def test_packaging_excludes_tools(self):
        import runpy

        config = runpy.run_path(str(ROOT / "setup.py"))
        self.assertNotIn("tools", config["TREES"])
        self.assertNotIn("tools", (ROOT / "MANIFEST.in").read_text())
        self.assertFalse(
            any(
                p.startswith("tools/")
                for p in json.loads((ROOT / "manifest.json").read_text())["files"]
            )
        )
        import tomllib

        project = tomllib.loads((ROOT / "pyproject.toml").read_text())
        self.assertNotIn("tools", project["tool"]["setuptools"]["packages"])
