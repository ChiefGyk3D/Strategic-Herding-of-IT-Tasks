import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit import cli_tasks


class HookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        git = self.root / ".git"
        git.mkdir()
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        (git / "objects").mkdir()
        (git / "refs").mkdir()
        self.hook = git / "hooks" / "pre-commit"

    def run_init(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = cli_tasks.main(
            ["init", "--hooks", *args], cwd=str(self.root), stdout=out, stderr=err
        )
        return code, err.getvalue()

    def test_install_and_idempotence(self):
        self.assertEqual(self.run_init()[0], 0)
        data = self.hook.read_bytes()
        self.assertIn(b"# managed by shit init --hooks", data)
        self.assertEqual(stat.S_IMODE(self.hook.stat().st_mode), 0o700)
        self.assertEqual(self.hook.stat().st_mode & 0o077, 0)
        self.hook.chmod(0o755)
        old_inode = self.hook.stat().st_ino
        self.assertEqual(self.run_init()[0], 0)
        self.assertNotEqual(self.hook.stat().st_ino, old_inode)
        self.assertEqual(self.hook.read_bytes(), data)
        self.assertEqual(stat.S_IMODE(self.hook.stat().st_mode), 0o700)
        self.assertEqual(self.hook.stat().st_mode & 0o077, 0)

    def test_creation_modes_and_restrictive_umask(self):
        from shit import hooks

        mkdir, open_file = os.mkdir, os.open
        with (
            mock.patch.object(hooks.os, "mkdir", wraps=mkdir) as made,
            mock.patch.object(hooks.os, "open", wraps=open_file) as opened,
        ):
            self.assertEqual(self.run_init()[0], 0)
        self.assertTrue(
            any(call.args[:2] == ("hooks", 0o700) for call in made.call_args_list)
        )
        self.assertTrue(
            any(
                len(call.args) >= 3
                and str(call.args[0]).startswith(".shit-hook-")
                and call.args[2] == 0o700
                for call in opened.call_args_list
            )
        )
        self.assertEqual(stat.S_IMODE(self.hook.parent.stat().st_mode), 0o700)

        self.hook.unlink()
        old_mask = os.umask(0o177)
        try:
            code, error = self.run_init()
        finally:
            os.umask(old_mask)
        self.assertNotEqual(code, 0)
        self.assertIn("owner cannot run the hook", error)
        self.assertEqual(list(self.hook.parent.iterdir()), [])

    def test_restrictive_umask_refuses_new_directory(self):
        old_mask = os.umask(0o177)
        try:
            code, error = self.run_init()
        finally:
            os.umask(old_mask)
        self.assertNotEqual(code, 0)
        self.assertIn("owner cannot run the hook", error)
        self.assertEqual(stat.S_IMODE(self.hook.parent.stat().st_mode), 0o600)
        self.hook.parent.chmod(0o700)
        self.assertFalse(self.hook.exists())

    def test_foreign_and_uninstall(self):
        self.hook.parent.mkdir()
        self.hook.write_text("foreign\n")
        self.assertNotEqual(self.run_init()[0], 0)
        self.assertIn("shit privacy-scan", self.run_init()[1])
        self.assertNotEqual(self.run_init("--uninstall")[0], 0)
        self.assertEqual(self.hook.read_text(), "foreign\n")

    def test_uninstall_managed(self):
        self.assertEqual(self.run_init()[0], 0)
        self.assertEqual(self.run_init("--uninstall")[0], 0)
        self.assertFalse(self.hook.exists())

    def test_symlinks_refused(self):
        self.hook.parent.symlink_to(self.root, target_is_directory=True)
        self.assertNotEqual(self.run_init()[0], 0)
        self.hook.parent.unlink()
        self.hook.parent.mkdir()
        self.hook.symlink_to(self.root / "target")
        self.assertNotEqual(self.run_init()[0], 0)

    def test_outside_hookspath_refused(self):
        (self.root / ".git" / "config").write_text("[core]\n hooksPath = ../outside\n")
        self.assertNotEqual(self.run_init()[0], 0)

    def test_global_config_not_read(self):
        home = self.root / "home"
        home.mkdir()
        sentinel = home / "sentinel"
        sentinel.write_text("untouched")
        (home / ".gitconfig").write_text("[core]\n hooksPath = " + str(home) + "\n")
        with mock.patch.dict(
            os.environ, {"HOME": str(home), "XDG_CONFIG_HOME": str(home)}
        ):
            self.assertEqual(self.run_init()[0], 0)
        self.assertEqual(sentinel.read_text(), "untouched")

    def test_hook_execution_and_missing_scanner(self):
        import shutil
        import subprocess
        import sys

        shell = shutil.which("sh")
        if not shell:
            self.skipTest("sh unavailable")
        self.assertEqual(self.run_init()[0], 0)
        bindir = self.root / "bin"
        bindir.mkdir()
        launcher = bindir / "shit"
        source = Path(__file__).resolve().parent.parent
        launcher.write_text(
            f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(source)!r})\nfrom shit.cli import main\nraise SystemExit(main())\n"
        )
        launcher.chmod(0o755)
        env = {"PATH": str(bindir), "HOME": str(self.root)}

        def run():
            return subprocess.run(
                [shell, str(self.hook)],
                cwd=self.root,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

        self.assertEqual(run().returncode, 0)
        finding = self.root / "finding.txt"
        finding.write_text("gh" + "p_" + "a1B2c3D4e5" * 4)
        result = run()
        self.assertEqual(result.returncode, 6)
        self.assertNotIn(finding.read_text(), result.stdout + result.stderr)
        launcher.unlink()
        result = run()
        self.assertEqual(result.returncode, 0)
        self.assertIn("unavailable", result.stderr)
        env["SHIT_HOOK_STRICT"] = "1"
        self.assertNotEqual(run().returncode, 0)

    def test_findings_block_even_when_scan_also_reports_error(self):
        import shutil
        import subprocess
        import sys

        shell = shutil.which("sh")
        if not shell:
            self.skipTest("sh unavailable")
        self.assertEqual(self.run_init()[0], 0)
        bindir = self.root / "bin"
        bindir.mkdir()
        launcher = bindir / "shit"
        source = Path(__file__).resolve().parent.parent
        launcher.write_text(
            f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(source)!r})\nfrom shit.cli import main\nraise SystemExit(main())\n"
        )
        launcher.chmod(0o755)
        (self.root / "finding.txt").write_text("gh" + "p_" + "a1B2c3D4e5" * 4)
        (self.root / "unsafe").symlink_to(self.root / "missing")
        result = subprocess.run(
            [shell, str(self.hook)],
            cwd=self.root,
            env={"PATH": str(bindir)},
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("finding.txt", result.stdout)
        self.assertIn("findings:", result.stdout)

    def test_fresh_install_race_preserves_foreign_hook(self):
        from shit import hooks

        link = os.link

        def race(src, dst, **kwargs):
            self.hook.write_text("foreign race\n")
            return link(src, dst, **kwargs)

        with (
            mock.patch.object(hooks.os, "link", side_effect=race),
            mock.patch.object(
                hooks.os,
                "replace",
                side_effect=AssertionError("fresh install used replace"),
            ),
        ):
            code, error = self.run_init()
        self.assertNotEqual(code, 0)
        self.assertIn("foreign", error)
        self.assertEqual(self.hook.read_text(), "foreign race\n")
        self.assertEqual(list(self.hook.parent.iterdir()), [self.hook])

    def test_old_managed_hook_updates_and_refuses_inode_swap(self):
        from shit import hooks

        self.hook.parent.mkdir()
        old = hooks.SCRIPT.replace(b"# version 1", b"# version 0")
        self.hook.write_bytes(old)
        original = hooks.os.stat

        def swapped(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if path == "pre-commit" and kwargs.get("follow_symlinks") is False:
                swapped.calls += 1
                if swapped.calls == 1:
                    values = list(result)
                    values[1] += 1
                    return os.stat_result(values)
            return result

        swapped.calls = 0
        with mock.patch.object(hooks.os, "stat", side_effect=swapped):
            self.assertNotEqual(self.run_init()[0], 0)
        self.assertEqual(self.hook.read_bytes(), old)
        with mock.patch.object(hooks.os, "rename", wraps=os.rename) as rename:
            self.assertEqual(self.run_init()[0], 0)
            rename.assert_called_once()
        self.assertEqual(self.hook.read_bytes(), hooks.SCRIPT)
        self.assertEqual(stat.S_IMODE(self.hook.stat().st_mode), 0o700)
        self.assertEqual(self.hook.stat().st_mode & 0o077, 0)

    def test_unsupported_hookspath_forms(self):
        config = self.root / ".git" / "config"
        for value in (
            '"custom-hooks"',
            r"custom\-hooks",
            "custom # comment",
            "custom ; comment",
        ):
            with self.subTest(value=value):
                config.write_text(f"[core]\n hooksPath = {value}\n")
                code, error = self.run_init()
                self.assertNotEqual(code, 0)
                self.assertIn("unsupported core.hooksPath form", error)
                self.assertFalse(self.hook.exists())

    def test_install_prints_verification(self):
        out, err = io.StringIO(), io.StringIO()
        code = cli_tasks.main(
            ["init", "--hooks"], cwd=str(self.root), stdout=out, stderr=err
        )
        self.assertEqual(code, 0)
        self.assertIn("git config --show-origin --get core.hooksPath", out.getvalue())
        self.assertIn("no output means", out.getvalue())
        self.assertIn("another directory", out.getvalue())

    def test_move_race_preserves_foreign_hook(self):
        from shit import hooks

        for uninstall in (True, False):
            with self.subTest(uninstall=uninstall):
                if not self.hook.parent.exists():
                    self.hook.parent.mkdir()
                self.hook.write_bytes(
                    hooks.SCRIPT.replace(b"# version 1", b"# version 0")
                )
                original_rename = os.rename
                foreign = b"foreign hook\x00contents\n"

                def race(
                    src,
                    dst,
                    *,
                    foreign=foreign,
                    original_rename=original_rename,
                    **kwargs,
                ):
                    self.hook.unlink()
                    self.hook.write_bytes(foreign)
                    return original_rename(src, dst, **kwargs)

                with mock.patch.object(hooks.os, "rename", side_effect=race):
                    code, error = self.run_init(*(["--uninstall"] if uninstall else []))
                self.assertNotEqual(code, 0)
                self.assertIn("preserved", error)
                self.assertEqual(self.hook.read_bytes(), foreign)

    def test_move_race_preserves_foreign_hook_when_restore_blocked(self):
        from shit import hooks

        self.assertEqual(self.run_init()[0], 0)
        original_rename, original_link = os.rename, os.link
        foreign = b"foreign race\n"

        def race(src, dst, **kwargs):
            self.hook.unlink()
            self.hook.write_bytes(foreign)
            return original_rename(src, dst, **kwargs)

        def block(src, dst, **kwargs):
            self.hook.write_bytes(b"new hook\n")
            return original_link(src, dst, **kwargs)

        with (
            mock.patch.object(hooks.os, "rename", side_effect=race),
            mock.patch.object(hooks.os, "link", side_effect=block),
        ):
            code, error = self.run_init("--uninstall")
        self.assertNotEqual(code, 0)
        preserved = list(self.hook.parent.glob(".shit-removing-*"))
        self.assertEqual(len(preserved), 1)
        self.assertIn(f".git/hooks/{preserved[0].name}", error)
        self.assertNotIn(str(self.root), error)
        self.assertEqual(preserved[0].read_bytes(), foreign)
        self.assertEqual(self.hook.read_bytes(), b"new hook\n")

    def test_uninstall_refuses_inode_swap(self):
        from shit import hooks

        self.assertEqual(self.run_init()[0], 0)
        original = hooks.os.stat

        def swapped(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if path == "pre-commit" and kwargs.get("follow_symlinks") is False:
                values = list(result)
                values[1] += 1
                return os.stat_result(values)
            return result

        with mock.patch.object(hooks.os, "stat", side_effect=swapped):
            self.assertNotEqual(self.run_init("--uninstall")[0], 0)
        self.assertTrue(self.hook.exists())
