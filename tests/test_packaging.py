"""Packaging (issue #127): the built wheel carries the role, pack, prompt and template files, and an
installed copy runs from outside the checkout and finds them through package resources."""

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile
from pathlib import Path
from unittest import mock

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


def missing_assets(wheel, required=REQUIRED):
    """The names in `required` that the wheel archive lacks."""
    with zipfile.ZipFile(wheel) as zf:
        names = set(zf.namelist())
    return [n for n in required if n not in names]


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
        self.assertEqual(missing_assets(self.wheels[0]), [])

    def test_every_manifest_file_is_in_the_wheel(self):
        import json
        names = set(zipfile.ZipFile(self.wheels[0]).namelist())
        listed = json.loads((ROOT / "manifest.json").read_text())["files"]
        self.assertGreaterEqual(len(listed), 20)
        missing = [f for f in listed if f"shit/_data/{f}" not in names]
        self.assertEqual(missing, [])

    def test_guard_bites_on_a_real_wheel_missing_one_asset(self):
        # Negative case: copy the real wheel without one required asset; the real check must name it.
        dropped = REQUIRED[0]
        short = Path(self.tmp.name) / "short.whl"
        with zipfile.ZipFile(self.wheels[0]) as src, zipfile.ZipFile(short, "w") as dst:
            for item in src.infolist():
                if item.filename != dropped:
                    dst.writestr(item, src.read(item.filename))
        self.assertEqual(missing_assets(short), [dropped])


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


def load_setup_module():
    spec = importlib.util.spec_from_file_location("shit_setup_under_test", ROOT / "setup.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_source_tree(base):
    for tree in ("prompts", "templates", ".claude", ".codex", ".agents", ".github/agents"):
        d = base / Path(*tree.split("/"))
        d.mkdir(parents=True)
        (d / "keep.md").write_text("x")
    (base / "manifest.json").write_text("{}")


class BuildCopy(unittest.TestCase):
    def test_a_rebuild_drops_assets_deleted_from_the_source(self):
        with tempfile.TemporaryDirectory(prefix="shit-copy-") as tmp:
            here, target = Path(tmp) / "src", Path(tmp) / "build" / "shit" / "_data"
            make_source_tree(here)
            mod = load_setup_module()
            mod.copy_assets(str(here), str(target))
            (here / "prompts" / "old.md").write_text("old")
            mod.copy_assets(str(here), str(target))
            self.assertTrue((target / "prompts" / "old.md").is_file())
            (here / "prompts" / "old.md").unlink()
            (target / "stray.md").write_text("stale")
            mod.copy_assets(str(here), str(target))
            self.assertFalse((target / "prompts" / "old.md").exists())
            self.assertFalse((target / "stray.md").exists())
            self.assertTrue((target / "prompts" / "keep.md").is_file())


class FallbackWalk(unittest.TestCase):
    """The checkout fallback never follows a link or opens a FIFO, and never reads outside its root."""

    def setUp(self):
        from shit import assets
        self.assets = assets
        self.tmp = tempfile.TemporaryDirectory(prefix="shit-walk-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        (self.root / "prompts").mkdir(parents=True)
        (self.root / "prompts" / "good.md").write_text("good")
        self.outside = Path(self.tmp.name) / "outside.md"
        self.outside.write_text("secret")
        os.symlink(self.outside, self.root / "prompts" / "link.md")
        os.mkfifo(self.root / "prompts" / "pipe.md")
        os.symlink(Path(self.tmp.name), self.root / "prompts" / "dirlink")
        patcher = mock.patch.object(assets, "data_root", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_only_regular_files_are_listed(self):
        names = [rel for rel, _ in self.assets.files_of("prompts")]
        self.assertEqual(names, ["prompts/good.md"])

    def test_a_linked_tree_is_not_followed(self):
        os.rename(self.root / "prompts", self.root / "real")
        os.symlink(self.root / "real", self.root / "prompts")
        self.assertEqual(self.assets.files_of("prompts"), [])

    def test_read_refuses_a_link_and_a_fifo_without_blocking(self):
        for name in ("link.md", "pipe.md"):
            with self.assertRaises(OSError):
                self.assets._read(self.root / "prompts" / name)
        self.assertEqual(self.assets._read(self.root / "prompts" / "good.md"), b"good")

    def test_export_never_copies_outside_content(self):
        dest = Path(self.tmp.name) / "dest"
        dest.mkdir()
        self.assertEqual(self.assets.export("prompts", str(dest)), 0)
        self.assertEqual(sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()),
                         ["prompts/good.md"])


class ExportWrites(unittest.TestCase):
    def setUp(self):
        from shit import assets
        self.assets = assets
        self.tmp = tempfile.TemporaryDirectory(prefix="shit-export-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "root"
        (self.root / "prompts").mkdir(parents=True)
        (self.root / "prompts" / "a.md").write_text("a")
        (self.root / "prompts" / "b.md").write_text("b")
        self.dest = Path(self.tmp.name) / "dest"
        self.dest.mkdir()
        patcher = mock.patch.object(assets, "data_root", return_value=self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def leftovers(self):
        return sorted(p.name for p in self.dest.rglob("*") if p.is_file())

    def test_a_write_failure_leaves_no_partial_file(self):
        with mock.patch.object(self.assets.os, "fsync", side_effect=OSError("disk full")):
            self.assertEqual(self.assets.export("prompts", str(self.dest)), 5)
        self.assertEqual(self.leftovers(), [])

    def test_a_failure_on_the_second_file_leaves_no_temporary_file(self):
        real = self.assets.os.fsync
        calls = []

        def flaky(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError("disk full")
            return real(fd)

        with mock.patch.object(self.assets.os, "fsync", side_effect=flaky):
            self.assertEqual(self.assets.export("prompts", str(self.dest)), 5)
        self.assertEqual([n for n in self.leftovers() if n.startswith(".shit-tmp")], [])

    def test_an_existing_destination_is_kept_and_refused(self):
        (self.dest / "prompts").mkdir()
        (self.dest / "prompts" / "b.md").write_text("mine")
        self.assertEqual(self.assets.export("prompts", str(self.dest)), 5)
        self.assertEqual((self.dest / "prompts" / "b.md").read_text(), "mine")
        self.assertEqual([n for n in self.leftovers() if n.startswith(".shit-tmp")], [])

    def test_a_raced_destination_is_not_replaced(self):
        # The pre-check passed, then the name appeared: the link step must refuse, not replace.
        (self.dest / "prompts").mkdir()
        fd = os.open(self.dest, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(FileExistsError):
                (self.dest / "prompts" / "a.md").write_text("mine")
                self.assets._write(fd, "prompts/a.md", b"new")
        finally:
            os.close(fd)
        self.assertEqual((self.dest / "prompts" / "a.md").read_text(), "mine")
        self.assertEqual([n for n in self.leftovers() if n.startswith(".shit-tmp")], [])


if __name__ == "__main__":
    unittest.main()
