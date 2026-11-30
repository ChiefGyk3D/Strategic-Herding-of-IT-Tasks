"""Packaging (issue #127): the built wheel carries the role, pack, prompt and template files, and an
installed copy runs from outside the checkout and finds them through package resources."""

import os
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path

import _bootstrap  # noqa: F401  (puts the repository root on sys.path)

ROOT = Path(__file__).resolve().parent.parent

REQUIRED = (
    "shit/_data/.claude/agents/implementer.md",
    "shit/_data/.claude/skills/pack-review-protocol/SKILL.md",
    "shit/_data/.codex/agents/reviewer.toml",
    "shit/_data/.agents/skills/pack-threat-model/SKILL.md",
    "shit/_data/.github/agents/planner.agent.md",
    "shit/_data/prompts/implementer.md",
    "shit/_data/templates/brief.md",
    "shit/_data/templates/config.toml",
    "shit/_data/manifest.json",
)


def build_wheel(out):
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--quiet", "-w", str(out), str(ROOT)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=300)
    wheels = sorted(Path(out).glob("shit_tasks-*.whl"))
    return wheels


class WheelContents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="shit-wheel-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.wheels = build_wheel(cls.tmp.name)

    def test_one_wheel_is_built(self):
        self.assertEqual(len(self.wheels), 1)

    def test_assets_are_in_the_wheel(self):
        names = set(zipfile.ZipFile(self.wheels[0]).namelist())
        missing = [n for n in REQUIRED if n not in names]
        self.assertEqual(missing, [])

    def test_every_manifest_file_is_in_the_wheel(self):
        import json
        names = set(zipfile.ZipFile(self.wheels[0]).namelist())
        listed = json.loads((ROOT / "manifest.json").read_text())["files"]
        self.assertGreaterEqual(len(listed), 20)
        missing = [f for f in listed if f"shit/_data/{f}" not in names]
        self.assertEqual(missing, [])

    def test_guard_bites_on_a_wheel_without_assets(self):
        # Negative case: the same check fails on an archive that lacks the data folder.
        bare = Path(self.tmp.name) / "bare.zip"
        with zipfile.ZipFile(bare, "w") as zf:
            zf.writestr("shit/cli.py", "")
        names = set(zipfile.ZipFile(bare).namelist())
        self.assertTrue([n for n in REQUIRED if n not in names])


class InstalledCopy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="shit-installed-")
        cls.addClassCleanup(cls.tmp.cleanup)
        base = Path(cls.tmp.name)
        wheel = build_wheel(base / "dist")[0]
        env_dir = base / "venv"
        venv.EnvBuilder(with_pip=True).create(env_dir)
        subprocess.run([str(env_dir / "bin" / "python"), "-m", "pip", "install", "--no-deps", "--quiet", str(wheel)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=300)
        cls.shit = str(env_dir / "bin" / "shit")
        cls.work = base / "elsewhere"
        cls.work.mkdir()

    def run_shit(self, *args):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        return subprocess.run([self.shit, *args], check=False, cwd=self.work, env=env, capture_output=True, text=True, timeout=60)

    def test_entry_point_runs_outside_the_checkout(self):
        res = self.run_shit("--version")
        self.assertEqual((res.returncode, res.stdout.startswith("shit ")), (0, True))

    def test_installed_package_is_not_the_checkout(self):
        res = subprocess.run([str(Path(self.shit).with_name("python")), "-I", "-c", "import shit; print(shit.__file__)"],
                             check=False, cwd=self.work, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0)
        self.assertNotIn(str(ROOT), res.stdout)

    def test_assets_list_finds_packaged_files(self):
        res = self.run_shit("assets", "list")
        self.assertEqual(res.returncode, 0)
        for line in ("claude: ", "codex: ", "copilot: ", "prompts: ", "templates: "):
            self.assertIn(line, res.stdout)
        self.assertNotIn(": 0 files", res.stdout)

    def test_assets_export_copies_and_refuses_to_overwrite(self):
        dest = self.work / "proj"
        dest.mkdir()
        res = self.run_shit("assets", "export", "claude", str(dest))
        self.assertEqual(res.returncode, 0)
        self.assertTrue((dest / ".claude" / "agents" / "implementer.md").is_file())
        again = self.run_shit("assets", "export", "claude", str(dest))
        self.assertEqual(again.returncode, 5)

    def test_assets_export_bad_arguments_are_usage_errors(self):
        self.assertEqual(self.run_shit("assets", "export", "nope", str(self.work)).returncode, 2)
        self.assertEqual(self.run_shit("assets").returncode, 2)


if __name__ == "__main__":
    unittest.main()
