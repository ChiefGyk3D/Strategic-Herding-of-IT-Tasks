"""Read-only doctor checks."""

import contextlib
import hashlib
import io
import os
import stat
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest import mock

from _bootstrap import make_git_dir

from shit import cli, cli_doctor, cli_tasks


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("DOCTOR_PROOF_DIR"))
        self.addCleanup(self.tmp.cleanup)
        # Default doctor checks must be independent of the caller's Git settings.
        self.enterContext(mock.patch.dict(os.environ, {"HOME": self.tmp.name}))
        for key in tuple(os.environ):
            if key.startswith("GIT_CONFIG") or key == "XDG_CONFIG_HOME":
                del os.environ[key]
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        make_git_dir(self.repo / ".git")
        self.old_cwd = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, self.old_cwd)

    def run_doctor(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["doctor"])
        return code, out.getvalue()

    def init_store(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_tasks.main(["init"], cwd=str(self.repo)), 0)

    def snapshot(self):
        result = {}
        for root, dirs, files in os.walk(self.repo):
            for name in dirs + files:
                path = Path(root) / name
                info = path.lstat()
                digest = (
                    hashlib.sha256(path.read_bytes()).hexdigest()
                    if stat.S_ISREG(info.st_mode)
                    else None
                )
                result[str(path.relative_to(self.repo))] = (
                    info.st_size,
                    stat.S_IMODE(info.st_mode),
                    digest,
                )
        return result

    def test_real_snapshot_with_store(self):
        self.init_store()
        before = self.snapshot()
        code, output = self.run_doctor()
        self.assertEqual(code, 0, output)
        self.assertEqual(before, self.snapshot())
        self.assertIn("store: readable", output)
        self.assertIn("not checked (doctor does not launch git)", output)

    def test_real_snapshot_without_store(self):
        before = self.snapshot()
        code, output = self.run_doctor()
        self.assertEqual(code, 0, output)
        self.assertEqual(before, self.snapshot())
        self.assertIn("store: not initialized (run shit init)", output)

    def test_old_python(self):
        version_info = namedtuple(
            "VersionInfo", "major minor micro releaselevel serial"
        )
        with mock.patch.object(
            sys, "version_info", version_info(3, 12, 15, "final", 0)
        ):
            code, output = self.run_doctor()
            self.assertEqual(code, 8)
            self.assertIn("python: 3.12 unsupported", output)
        with mock.patch.object(sys, "version_info", version_info(3, 13, 0, "final", 0)):
            code, output = self.run_doctor()
            self.assertEqual(code, 0)
            self.assertIn("python: 3.13 supported", output)

    def test_python_floor_matches_metadata_and_docs(self):
        root = Path(__file__).resolve().parent.parent
        min_str = f"{cli_doctor.store.MIN_PYTHON[0]}.{cli_doctor.store.MIN_PYTHON[1]}"
        self.assertEqual(cli_doctor.store.MIN_PYTHON, (3, 13))
        self.assertIn(
            f'requires-python = ">={min_str}"',
            (root / "pyproject.toml").read_text(encoding="utf-8"),
        )
        self.assertIn(
            f"Python {min_str}", (root / "README.md").read_text(encoding="utf-8")
        )
        self.assertIn(
            f"Python {min_str}",
            (root / "docs" / "doctor.md").read_text(encoding="utf-8"),
        )
        self.assertIn(
            f"Python {min_str}",
            (root / "docs" / "store.md").read_text(encoding="utf-8"),
        )
        self.assertIn(
            f"Python {min_str}",
            (root / "docs" / "install.md").read_text(encoding="utf-8"),
        )

    def test_detached_head(self):
        (self.repo / ".git" / "HEAD").write_text("a" * 40 + "\n")
        self.assertIn("branch detached", self.run_doctor()[1])

    def test_invalid_head_and_symlink(self):
        head = self.repo / ".git" / "HEAD"
        head.write_text("ref: refs/heads/bad name\n")
        self.assertIn("git: unavailable", self.run_doctor()[1])
        head.unlink()
        head.symlink_to(self.repo / "target")
        self.assertIn("git: unavailable", self.run_doctor()[1])

    def test_store_unreadable(self):
        self.init_store()
        with mock.patch.object(
            cli_doctor.store, "connect_for_migration", side_effect=OSError
        ):
            self.assertEqual(self.run_doctor()[0], 8)

    def test_store_schema_failure(self):
        self.init_store()
        with mock.patch.object(
            cli_doctor.store_migrate, "schema_version", return_value=999
        ):
            self.assertEqual(self.run_doctor()[0], 8)

    def test_open_permissions(self):
        self.init_store()
        (self.repo / ".shit").chmod(0o750)
        self.assertEqual(self.run_doctor()[0], 8)

    def test_adapter_missing(self):
        with mock.patch.object(cli_doctor.shutil, "which", return_value=None):
            code, output = self.run_doctor()
        self.assertEqual(code, 0)
        self.assertIn("optional", output)

    def test_wal_refused(self):
        self.init_store()
        (self.repo / ".shit" / (cli_doctor.store.DB_NAME + "-wal")).write_bytes(b"x")
        self.assertEqual(self.run_doctor()[0], 8)

    def test_full_directory_mode(self):
        self.init_store()
        for mode in (0o701, 0o2700):
            with self.subTest(mode=mode):
                (self.repo / ".shit").chmod(mode)
                code, output = self.run_doctor()
                self.assertEqual(code, 8)
                self.assertIn("store folder: too open", output)

    def test_unreadable_head_keeps_store_diagnostics(self):
        self.init_store()
        with mock.patch.object(cli_doctor, "_branch", side_effect=OSError):
            code, output = self.run_doctor()
        self.assertEqual(code, 0, output)
        self.assertIn("store: readable", output)

    def test_branch_refname_rules(self):
        head = self.repo / ".git" / "HEAD"
        for name, valid in (
            ("feature/foo+bar", True),
            ("foo..bar", False),
            ("foo/.bar", False),
            ("foo/bar.lock", False),
            ("foo@{bar", False),
            ("@", False),
            ("foo//bar", False),
        ):
            with self.subTest(name=name):
                head.write_text(f"ref: refs/heads/{name}\n")
                output = self.run_doctor()[1]
                self.assertIn("branch " + name if valid else "git: unavailable", output)

    def test_hostile_branch_characters_are_unavailable(self):
        head = self.repo / ".git" / "HEAD"
        for char in (
            "\u202e",
            "\u0085",
            "\u200b",
            "\u2028",
            "\u009b",
            "\x1b",
            "\u00a0",
            "\ue000",
            "\u0378",
        ):
            with self.subTest(character=ascii(char)):
                head.write_text(
                    f"ref: refs/heads/feature/{char}name\n", encoding="utf-8"
                )
                code, output = self.run_doctor()
                self.assertEqual(code, 0)
                self.assertIn("git: unavailable", output)
                self.assertNotIn(char, output)

    def test_printable_unicode_branch_is_escaped(self):
        (self.repo / ".git" / "HEAD").write_text(
            "ref: refs/heads/café\n", encoding="utf-8"
        )
        code, output = self.run_doctor()
        self.assertEqual(code, 0)
        self.assertIn(r"branch caf\xe9", output)
        self.assertNotIn("é", output)

    def test_repository_text_output_is_escaped(self):
        hostile = "name\x1b\u202eé"
        with (
            mock.patch.object(cli_doctor, "_branch", return_value=hostile),
            mock.patch.object(
                cli_doctor, "_configured_adapters", return_value={hostile}
            ),
            mock.patch.object(cli_doctor.shutil, "which", return_value=None),
        ):
            code, output = self.run_doctor()
        self.assertEqual(code, 0)
        self.assertEqual(output.count(r"name\x1b\u202e\xe9"), 2)
        for char in ("\x1b", "\u202e", "é"):
            self.assertNotIn(char, output)

    def test_configured_prompt_only(self):
        (self.repo / "config.toml").write_text(
            '[providers.manual]\nadapter = "prompt"\n'
        )
        with mock.patch.object(cli_doctor.shutil, "which", return_value=None):
            code, output = self.run_doctor()
        self.assertEqual(code, 0, output)
        self.assertIn("adapter prompt:", output)
        self.assertNotIn("missing", output)

    def test_configured_antigravity_checks_agy_binary(self):
        (self.repo / "config.toml").write_text(
            '[providers.agy]\nadapter = "antigravity"\n'
        )
        with mock.patch.object(
            cli_doctor.shutil,
            "which",
            side_effect=lambda cmd: "/usr/bin/agy" if cmd == "agy" else None,
        ) as which_mock:
            code, output = self.run_doctor()
        self.assertEqual(code, 0, output)
        which_mock.assert_called_once_with("agy")
        self.assertIn("adapter antigravity: found", output)

    def test_parent_swap_during_open_refused(self):
        self.init_store()
        original = cli_doctor.store.connect_for_migration

        def swap(*args, **kwargs):
            folder = self.repo / ".shit"
            folder.rename(self.repo / ".old-shit")
            import shutil

            shutil.copytree(self.repo / ".old-shit", folder)
            return original(*args, **kwargs)

        with mock.patch.object(
            cli_doctor.store, "connect_for_migration", side_effect=swap
        ):
            self.assertEqual(self.run_doctor()[0], 8)

    def test_wal_appearing_during_open_refused(self):
        self.init_store()
        original = cli_doctor.store.connect_for_migration

        def appear(*args, **kwargs):
            conn = original(*args, **kwargs)
            (self.repo / ".shit" / (cli_doctor.store.DB_NAME + "-wal")).write_bytes(
                b"x"
            )
            return conn

        with mock.patch.object(
            cli_doctor.store, "connect_for_migration", side_effect=appear
        ):
            self.assertEqual(self.run_doctor()[0], 8)

    def test_usage(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli_doctor.main(["bad"]), 2)
            self.assertEqual(cli_doctor.main(["--json"]), 2)
            self.assertEqual(cli_doctor.main(["--client", "codex"]), 2)
            self.assertEqual(cli_doctor.main(["--hooks-e2e", "--strict-data-class"]), 2)
            self.assertEqual(
                cli_doctor.main(["--hooks-e2e", "--config", "config.toml"]), 2
            )
            self.assertEqual(
                cli_doctor.main(
                    [
                        "--hooks-e2e",
                        "--failclosed-config",
                        "/etc/shit/failclosed.toml",
                        "--user-failclosed-config",
                        "/tmp/failclosed.toml",
                    ]
                ),
                2,
            )
            self.assertEqual(cli_doctor.main(["--hooks-e2e", "--client", "unknown"]), 2)

    def test_hooks_e2e_cli_runs_and_prints_text_and_json(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(["doctor", "--hooks-e2e"])
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn("hooks-e2e (in-process): PASS", out.getvalue())
        self.assertIn("scripts/hooks_e2e_run.py", out.getvalue())

        with contextlib.redirect_stdout(io.StringIO()) as out_json:
            code_json = cli.main(["doctor", "--hooks-e2e", "--json"])
        self.assertEqual(code_json, 0, out_json.getvalue())
        self.assertTrue(out_json.getvalue().isascii())
        self.assertIn('"ok":true', out_json.getvalue())
