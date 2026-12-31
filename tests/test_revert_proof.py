# SPDX-License-Identifier: Apache-2.0
"""Unit, adversarial, and end-to-end tests for `shit revert-proof` and `scripts/revert_proof_run.py` (#433)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import _bootstrap  # noqa: F401

from shit import cli, cli_revert_proof
from shit import revert_proof as rp

ROOT = Path(__file__).resolve().parent.parent


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "revert_proof_run_under_test", ROOT / "scripts" / "revert_proof_run.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


runner_mod = _load_runner()


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Test User",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test User",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "LC_ALL": "C",
    }
    proc = subprocess.run(
        ["/usr/bin/git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.strip()


class PureRevertProofTests(unittest.TestCase):
    def test_git_ref_validation(self):
        for good in (
            "HEAD",
            "origin/main",
            "feat/433-test",
            "a" * 40,
            "HEAD~1",
            "v1.0.0",
        ):
            self.assertEqual(rp.validate_git_ref(good, "--base"), good)
        for bad in (
            "",
            "-flag",
            "main..head",
            "a//b",
            "HEAD@{1}",
            "refs/heads/.hidden",
            "refs/heads/main.lock",
            "main/",
            "main.",
            "main\nfoo",
            "main\x00",
        ):
            with self.subTest(bad=bad), self.assertRaises(rp.RevertProofError):
                rp.validate_git_ref(bad, "--base")

    def test_relpath_and_test_target_validation(self):
        self.assertEqual(rp.validate_repo_relpath("pkg/mod.py"), "pkg/mod.py")
        for bad in (
            "",
            "/etc/passwd",
            "-rf",
            "a/../b",
            ".git/config",
            "a\\b",
            "a\x00b",
        ):
            with self.subTest(bad=bad), self.assertRaises(rp.RevertProofError):
                rp.validate_repo_relpath(bad)
        self.assertEqual(
            rp.validate_test_target("tests/test_x.py::TestA::test_b"),
            "tests/test_x.py::TestA::test_b",
        )
        for bad in (
            "",
            "-k",
            "/abs/test.py",
            "../test.py",
            ".git/x",
            "a\\b.py",
            "::only",
        ):
            with self.subTest(bad=bad), self.assertRaises(rp.RevertProofError):
                rp.validate_test_target(bad)

    def test_is_test_path_and_extra_globs(self):
        for test_file in (
            "tests/test_a.py",
            "pkg/test/helper.py",
            "web/__tests__/a.js",
            "conftest.py",
            "test_unit.py",
            "mod_test.py",
            "mod_test.go",
            "suite.bats",
        ):
            self.assertTrue(rp.is_test_path(test_file), test_file)
        self.assertFalse(rp.is_test_path("pkg/logic.py"))
        self.assertTrue(rp.is_test_path("qa/checks/smoke.py", ("qa/checks/*.py",)))

    def test_select_revert_files_refuses_test_target_and_empty_prod(self):
        changes = {"pkg/app.py": "M", "tests/test_app.py": "M"}
        selected, kept = rp.select_revert_files(changes)
        self.assertEqual(selected, {"pkg/app.py": "M"})
        self.assertEqual(kept, ("tests/test_app.py",))
        with self.assertRaises(rp.RevertProofError):
            rp.select_revert_files(changes, targets=("tests/test_app.py",))
        with self.assertRaises(rp.RevertProofError):
            rp.select_revert_files(changes, targets=("pkg/missing.py",))
        with self.assertRaises(rp.RevertProofError):
            rp.select_revert_files({"tests/test_only.py": "M"})

    def test_parse_diff_name_status_strict(self):
        raw = b"M\x00pkg/a.py\x00A\x00tests/test_a.py\x00"
        self.assertEqual(
            rp.parse_diff_name_status(raw),
            {"pkg/a.py": "M", "tests/test_a.py": "A"},
        )
        for bad in (b"M\x00pkg/a.py", b"M\x00", b"M\x00../escape.py\x00"):
            with self.subTest(bad=bad), self.assertRaises(rp.RevertProofError):
                rp.parse_diff_name_status(bad)

    def test_judge_reverted_exit_rejects_vacuous_exits(self):
        run = lambda rc, out="", err="", to=False: rp.CommandRun(rc, out, err, to, 0.1)
        self.assertEqual(
            rp.judge_reverted_exit(run(1), runner="pytest", baseline_passed=True),
            (True, "tests-failed"),
        )
        self.assertEqual(
            rp.judge_reverted_exit(run(0), runner="pytest", baseline_passed=True),
            (False, "still-passed"),
        )
        for bad_rc in (3, 4, 5, -9):
            self.assertEqual(
                rp.judge_reverted_exit(
                    run(bad_rc), runner="pytest", baseline_passed=True
                ),
                (False, "invalid-reverted-exit"),
                bad_rc,
            )
        self.assertEqual(
            rp.judge_reverted_exit(
                run(2, err="ImportError: cannot import name 'fix'"),
                runner="pytest",
                baseline_passed=True,
            ),
            (True, "collection-error-after-green-baseline"),
        )
        # Without a green baseline, pytest exit 2 is refused.
        self.assertEqual(
            rp.judge_reverted_exit(
                run(2, err="ImportError: x"), runner="pytest", baseline_passed=False
            ),
            (False, "invalid-reverted-exit"),
        )
        # KeyboardInterrupt under exit 2 is never accepted.
        self.assertEqual(
            rp.judge_reverted_exit(
                run(2, err="KeyboardInterrupt\nImportError"),
                runner="pytest",
                baseline_passed=True,
            ),
            (False, "invalid-reverted-exit"),
        )
        self.assertEqual(
            rp.judge_reverted_exit(
                run(None, to=True), runner="unittest", baseline_passed=True
            ),
            (False, "timeout"),
        )
        self.assertEqual(
            rp.judge_reverted_exit(run(2), runner="unittest", baseline_passed=True),
            (False, "invalid-reverted-exit"),
        )

    def test_plan_roundtrip_and_tamper_refusal(self):
        plan = rp.build_plan(
            base_ref="main",
            head_ref="HEAD",
            test_targets=("tests/test_app.py",),
            runner="unittest",
            timeout=30,
        )
        raw = rp.render_plan(plan).encode("utf-8")
        self.assertEqual(rp.parse_plan(raw), plan)

        # Duplicate JSON key refused.
        dup = b'{"schema":"revert-proof-plan","schema":"revert-proof-plan"}'
        with self.assertRaises(rp.RevertProofError):
            rp.parse_plan(dup)
        # Unknown key refused.
        extra = dict(plan, extra=1)
        with self.assertRaises(rp.RevertProofError):
            rp.parse_plan(json.dumps(extra).encode("utf-8"))
        # Bool timeout refused.
        bad_timeout = dict(plan, timeout=True)
        with self.assertRaises(rp.RevertProofError):
            rp.parse_plan(json.dumps(bad_timeout).encode("utf-8"))

    def test_cli_routes_and_emits_plan(self):
        self.assertIn("revert-proof", cli.ROUTES)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(
                [
                    "revert-proof",
                    "--base",
                    "main",
                    "--test",
                    "tests/test_demo.py",
                    "--runner",
                    "unittest",
                ]
            )
        self.assertEqual(code, 0, err.getvalue())
        parsed = rp.parse_plan(out.getvalue().encode("utf-8"))
        self.assertEqual(parsed["base_ref"], "main")
        self.assertEqual(parsed["runner"], "unittest")

        # Invalid option never echoes rejected value.
        out2, err2 = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out2), contextlib.redirect_stderr(err2):
            bad_code = cli_revert_proof.main(
                ["--base", "bad..ref-secret", "--test", "tests/t.py"]
            )
        self.assertEqual(bad_code, 2)
        self.assertNotIn("bad..ref-secret", out2.getvalue() + err2.getvalue())


class RunnerEndToEndTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="shit-rp-test-")
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.wt_root = self.base / "wt-root"
        os.mkdir(self.wt_root, 0o700)

        _git(self.repo, "init", "-b", "main")
        (self.repo / "app").mkdir()
        (self.repo / "tests").mkdir()
        (self.repo / "app" / "__init__.py").write_text("", encoding="utf-8")
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\n"
            "from app.calc import double\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_zero(self):\n"
            "        self.assertEqual(double(0), 0)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "initial buggy baseline")

    def test_verified_revert_proof_cleans_up_and_leaves_caller_untouched(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_calc.py").write_text(
            "import os, unittest\n"
            "from app.calc import double\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_double(self):\n"
            "        self.assertEqual(double(4), 8)\n"
            "    def test_no_secret_env(self):\n"
            "        self.assertNotIn('GH_TOKEN', os.environ)\n"
            "        self.assertNotIn('SUPER_SECRET_API_KEY', os.environ)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix double and add test")
        before_head = _git(self.repo, "rev-parse", "HEAD")

        # Also leave an untracked file in caller worktree to prove caller is never mutated.
        (self.repo / "local_note.txt").write_text("untouched\n", encoding="utf-8")

        report = runner_mod.run_revert_proof(
            self.repo,
            base_ref="HEAD~1",
            head_ref="HEAD",
            test_targets=("tests/test_calc.py",),
            runner="unittest",
            timeout=30,
            worktree_root=self.wt_root,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GH_TOKEN": "ghp_must_not_leak",
                "SUPER_SECRET_API_KEY": "secret_value",
            },
        )
        self.assertEqual(report.code, rp.EXIT_VERIFIED)
        self.assertEqual(report.result, "verified")
        self.assertEqual(report.reverted_files, ("app/calc.py",))
        self.assertEqual(report.kept_test_files, ("tests/test_calc.py",))
        self.assertEqual(report.baseline_exit, 0)
        self.assertEqual(report.reverted_exit, 1)
        self.assertTrue(report.cleaned_up)
        # Throwaway directories removed cleanly.
        self.assertEqual(list(self.wt_root.iterdir()), [])
        # Caller repo untouched.
        self.assertEqual(_git(self.repo, "rev-parse", "HEAD"), before_head)
        self.assertEqual((self.repo / "local_note.txt").read_text(), "untouched\n")
        self.assertIn("return x * 2", (self.repo / "app" / "calc.py").read_text())

    def test_tautological_test_caught_with_exit_1(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        # Tautological test: only checks double(0) == 0, which passes even when reverted!
        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\n"
            "from app.calc import double\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_tautological(self):\n"
            "        self.assertEqual(double(0), 0)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix with tautological test")

        report = runner_mod.run_revert_proof(
            self.repo,
            base_ref="HEAD~1",
            head_ref="HEAD",
            test_targets=("tests/test_calc.py",),
            runner="unittest",
            timeout=30,
            worktree_root=self.wt_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        self.assertEqual(report.code, rp.EXIT_STILL_PASSED)
        self.assertEqual(report.result, "failed")
        self.assertEqual(report.reason, "still-passed")
        self.assertEqual(report.reverted_exit, 0)
        self.assertTrue(report.cleaned_up)
        self.assertEqual(list(self.wt_root.iterdir()), [])

    def test_baseline_failure_returns_exit_11(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 3\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\n"
            "from app.calc import double\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_broken(self):\n"
            "        self.assertEqual(double(4), 8)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "broken fix")

        report = runner_mod.run_revert_proof(
            self.repo,
            base_ref="HEAD~1",
            head_ref="HEAD",
            test_targets=("tests/test_calc.py",),
            runner="unittest",
            timeout=30,
            worktree_root=self.wt_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        self.assertEqual(report.code, rp.EXIT_BASELINE_FAILED)
        self.assertEqual(report.reason, "baseline-failed")
        self.assertTrue(report.cleaned_up)

    def test_added_production_file_reverted_via_git_rm(self):
        (self.repo / "app" / "new_guard.py").write_text(
            "def check(v):\n    return v > 0\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_guard.py").write_text(
            "import unittest\n"
            "class T(unittest.TestCase):\n"
            "    def test_guard_exists(self):\n"
            "        from app.new_guard import check\n"
            "        self.assertTrue(check(1))\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "add new guard")

        report = runner_mod.run_revert_proof(
            self.repo,
            base_ref="HEAD~1",
            head_ref="HEAD",
            test_targets=("tests/test_guard.py",),
            runner="unittest",
            timeout=30,
            worktree_root=self.wt_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        self.assertEqual(report.code, rp.EXIT_VERIFIED)
        self.assertEqual(report.reverted_files, ("app/new_guard.py",))
        self.assertTrue(report.cleaned_up)

    def test_specific_commit_reverse_apply_works(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        _git(self.repo, "add", "app/calc.py")
        _git(self.repo, "commit", "-m", "fix double")
        fix_sha = _git(self.repo, "rev-parse", "HEAD")

        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\n"
            "from app.calc import double\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_double(self):\n"
            "        self.assertEqual(double(3), 6)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", "tests/test_calc.py")
        _git(self.repo, "commit", "-m", "add test in later commit")

        report = runner_mod.run_revert_proof(
            self.repo,
            commit_ref=fix_sha,
            head_ref="HEAD",
            test_targets=("tests/test_calc.py",),
            runner="unittest",
            timeout=30,
            worktree_root=self.wt_root,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        )
        self.assertEqual(report.code, rp.EXIT_VERIFIED)
        self.assertEqual(report.commit_sha, fix_sha)
        self.assertTrue(report.cleaned_up)

    def test_timeout_returns_exit_12_and_cleans_up(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix")

        def fake_timeout(argv, cwd, env, timeout):
            return rp.CommandRun(None, "", "timed out", True, timeout)

        report = runner_mod.run_revert_proof(
            self.repo,
            base_ref="HEAD~1",
            head_ref="HEAD",
            test_targets=("tests/test_calc.py",),
            runner="unittest",
            timeout=5,
            worktree_root=self.wt_root,
            env={"PATH": "/usr/bin:/bin"},
            test_runner=fake_timeout,
        )
        self.assertEqual(report.code, rp.EXIT_TIMEOUT)
        self.assertEqual(report.reason, "baseline-timeout")
        self.assertTrue(report.cleaned_up)

    def test_cleanup_failure_exits_14_never_silent(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\nfrom app.calc import double\n"
            "class T(unittest.TestCase):\n"
            "    def test_d(self):\n        self.assertEqual(double(2), 4)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix")

        with mock.patch.object(runner_mod, "_cleanup_worktree", return_value=False):
            report = runner_mod.run_revert_proof(
                self.repo,
                base_ref="HEAD~1",
                head_ref="HEAD",
                test_targets=("tests/test_calc.py",),
                runner="unittest",
                timeout=30,
                worktree_root=self.wt_root,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
        self.assertEqual(report.code, rp.EXIT_CLEANUP_FAILED)
        self.assertEqual(report.reason, "cleanup-failed")
        self.assertFalse(report.cleaned_up)
        # Manually clean the mocked-skipped throwaway worktree so temp dir stays clean.
        for leftover in list(self.wt_root.iterdir()):
            if leftover.name.startswith("rp-"):
                _git(self.repo, "worktree", "remove", "--force", str(leftover))

    def test_unsafe_worktree_root_refused(self):
        # World/group writable directory refused.
        bad_mode = self.base / "bad-mode"
        bad_mode.mkdir()
        os.chmod(bad_mode, 0o755)
        with self.assertRaises(rp.RevertProofError):
            runner_mod.ensure_private_root(bad_mode, self.repo)

        # Symlink refused.
        link = self.base / "link-root"
        os.symlink(self.wt_root, link)
        with self.assertRaises(rp.RevertProofError):
            runner_mod.ensure_private_root(link, self.repo)

        # Worktree root inside target repo refused.
        inside = self.repo / ".private-wt"
        os.mkdir(inside, 0o700)
        with self.assertRaises(rp.RevertProofError):
            runner_mod.ensure_private_root(inside, self.repo)

    def test_plan_file_execution_via_runner_main(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        (self.repo / "tests" / "test_calc.py").write_text(
            "import unittest\nfrom app.calc import double\n"
            "class T(unittest.TestCase):\n"
            "    def test_d(self):\n        self.assertEqual(double(5), 10)\n",
            encoding="utf-8",
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix")

        plan_out = io.StringIO()
        with contextlib.redirect_stdout(plan_out):
            c = cli.main(
                [
                    "revert-proof",
                    "--base",
                    "HEAD~1",
                    "--test",
                    "tests/test_calc.py",
                    "--runner",
                    "unittest",
                ]
            )
        self.assertEqual(c, 0)
        plan_file = self.base / "rp-plan.json"
        plan_file.write_text(plan_out.getvalue(), encoding="utf-8")

        out, err = io.StringIO(), io.StringIO()
        rc = runner_mod.main(
            [
                "--plan",
                "rp-plan.json",
                "--repo",
                str(self.repo),
                "--worktree-root",
                str(self.wt_root),
                "--json",
            ],
            cwd=self.base,
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            out=out,
            err=err,
        )
        self.assertEqual(rc, 0, err.getvalue())
        receipt = json.loads(out.getvalue())
        self.assertEqual(receipt["schema"], rp.RECEIPT_SCHEMA)
        self.assertEqual(receipt["result"], "verified")
        self.assertTrue(receipt["cleaned_up"])

    def test_dangerous_local_git_config_refused_before_worktree_add(self):
        (self.repo / "app" / "calc.py").write_text(
            "def double(x):\n    return x * 2\n", encoding="utf-8"
        )
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "fix")

        for key, val in (
            ("filter.evil.smudge", "/bin/true"),
            ("diff.evil.textconv", "/bin/true"),
            ("include.path", "/tmp/evil.gitconfig"),
        ):
            with self.subTest(key=key):
                _git(self.repo, "config", "--local", key, val)
                try:
                    with self.assertRaises(rp.RevertProofError):
                        runner_mod.run_revert_proof(
                            self.repo,
                            base_ref="HEAD~1",
                            head_ref="HEAD",
                            test_targets=("tests/test_calc.py",),
                            runner="unittest",
                            timeout=30,
                            worktree_root=self.wt_root,
                            env={"PATH": "/usr/bin:/bin"},
                        )
                    self.assertEqual(list(self.wt_root.iterdir()), [])
                finally:
                    _git(self.repo, "config", "--local", "--unset-all", key)

    def test_untrusted_python_executable_refused(self):
        import sys as _sys

        # Default (None) pins /proc/self/exe via /proc/self/fd/<fd> with argv0 = sys.executable.
        argv0, exec_path, fd = runner_mod.open_python_executable(None)
        try:
            self.assertEqual(argv0, _sys.executable)
            self.assertEqual(exec_path, f"/proc/self/fd/{fd}")
        finally:
            os.close(fd)

        # Default (None) succeeds even when /proc/self/exe is 0o777 and builder-owned
        # (matching GitHub Actions ubuntu-24.04 /opt/hostedtoolcache after chmod -R 777 /opt).
        ci_toolcache_stat = os.stat_result(
            (stat.S_IFREG | 0o777, 1, 1, 1, os.geteuid() + 1000, 1000, 1024, 0, 0, 0)
        )
        with mock.patch.object(os, "fstat", return_value=ci_toolcache_stat):
            ci_argv0, ci_exec, ci_fd = runner_mod.open_python_executable(None)
            try:
                self.assertEqual(ci_argv0, _sys.executable)
                self.assertEqual(ci_exec, f"/proc/self/fd/{ci_fd}")
            finally:
                os.close(ci_fd)

        # Default (None) still rejects non-regular or non-executable /proc/self/exe descriptors.
        for bad_mode in (stat.S_IFIFO | 0o755, stat.S_IFREG | 0o644):
            bad_stat = os.stat_result(
                (bad_mode, 1, 1, 1, os.geteuid(), os.getegid(), 1024, 0, 0, 0)
            )
            with (
                self.subTest(bad_mode=oct(bad_mode)),
                mock.patch.object(os, "fstat", return_value=bad_stat),
                self.assertRaises(rp.RevertProofError),
            ):
                runner_mod.open_python_executable(None)

        # Only a verified private group can write an ancestor of explicit --python.
        grp_dir = self.base / "grp-dir"
        os.mkdir(grp_dir, 0o775)
        os.chmod(grp_dir, 0o775)
        grp_py = grp_dir / "python3"
        grp_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(grp_py, 0o750)
        with (
            mock.patch("shit.trust.private_group", return_value=False),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(grp_py))
        with mock.patch("shit.trust.private_group", return_value=True):
            _, _, fd = runner_mod.open_python_executable(str(grp_py))
            os.close(fd)

        # Explicit --python rejects group-writable 0o775 binary even in a 0o700 dir.
        strict_dir = self.base / "strict-dir"
        os.mkdir(strict_dir, 0o700)
        grp_write_py = strict_dir / "python3-grp"
        grp_write_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(grp_write_py, 0o775)
        with (
            mock.patch("shit.trust.private_group", return_value=True),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(grp_write_py))

        # Explicit --python rejects symlink pointing to a group-writable 0o775 target.
        grp_link = strict_dir / "python3-grp-link"
        os.symlink(grp_write_py, grp_link)
        with (
            mock.patch("shit.trust.private_group", return_value=True),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(grp_link))

        # Explicit --python rejects foreign-owned binary even with 0o755 permissions.
        foreign_py = strict_dir / "python3-foreign"
        foreign_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(foreign_py, 0o755)
        real_lstat = Path.lstat

        def _fake_foreign_lstat(path_self):
            st = real_lstat(path_self)
            if path_self == foreign_py:
                return os.stat_result(
                    (
                        stat.S_IFREG | 0o755,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        os.geteuid() + 1000,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with (
            mock.patch.object(Path, "lstat", _fake_foreign_lstat),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(foreign_py))

        # Explicit --python in a 0o700 dir pins /proc/self/fd/<fd> and resolves non-venv symlinks.
        venv_root = self.base / "fake-venv"
        venv_bin = venv_root / "bin"
        os.mkdir(venv_root, 0o700)
        os.mkdir(venv_bin, 0o700)
        py_exec_target = venv_bin / "real-python"
        py_exec_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(py_exec_target, 0o700)
        py_link = venv_bin / "python3"
        os.symlink(py_exec_target, py_link)
        a1, e1, fd1 = runner_mod.open_python_executable(str(py_link))
        try:
            self.assertEqual(a1, str(py_exec_target))
            self.assertEqual(e1, f"/proc/self/fd/{fd1}")
        finally:
            os.close(fd1)

        # With pyvenv.cfg present, argv0 stays the venv launcher while exec_path stays /proc/self/fd/<fd>.
        (venv_root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        a2, e2, fd2 = runner_mod.open_python_executable(str(py_link))
        try:
            self.assertEqual(a2, str(py_link))
            self.assertEqual(e2, f"/proc/self/fd/{fd2}")
        finally:
            os.close(fd2)

        # World-writable binary refused.
        writable_dir = self.base / "w-dir"
        os.mkdir(writable_dir, 0o700)
        bad_py = writable_dir / "python3"
        bad_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(bad_py, 0o777)
        with (
            mock.patch("shit.trust.private_group", return_value=True),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(bad_py))

        # Binary inside a world-writable ancestor directory refused.
        bad_parent = self.base / "world-parent"
        bad_parent.mkdir()
        os.chmod(bad_parent, 0o777)
        py_in_bad = bad_parent / "python3"
        py_in_bad.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(py_in_bad, 0o700)
        with (
            mock.patch("shit.trust.private_group", return_value=True),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(str(py_in_bad))

        # Missing /proc/self/fd fails closed.
        with (
            mock.patch.object(runner_mod, "_has_proc_fd", return_value=False),
            self.assertRaises(rp.RevertProofError),
        ):
            runner_mod.open_python_executable(None)

        # Relative, '..', and NUL refused.
        for bad in ("python3", f"{venv_bin}/../bin/python3", f"{py_link}\x00x"):
            with self.subTest(bad=bad), self.assertRaises(rp.RevertProofError):
                runner_mod.open_python_executable(bad)

        # _sanitize_sys_path puts repo_root first and excludes site-packages/dist-packages/PYTHONPATH/script-dir.
        fake_site = os.path.join(_sys.base_prefix, "lib", "python3.13", "site-packages")
        cleaned = runner_mod._sanitize_sys_path(
            str(ROOT),
            raw_sys_path=[
                "",
                ".",
                fake_site,
                "/tmp/evil-pypath",
                str(ROOT / "scripts"),
            ],
            raw_pythonpath="/tmp/evil-pypath",
        )
        self.assertEqual(cleaned[0], os.path.realpath(str(ROOT)))
        self.assertNotIn(os.path.realpath(fake_site), cleaned)
        self.assertNotIn("/tmp/evil-pypath", cleaned)
        self.assertNotIn(str(ROOT / "scripts"), cleaned)

    def test_cleanup_fails_closed_when_worktree_prune_fails(self):
        fake_wt = self.wt_root / "rp-deadbeef1234"
        os.mkdir(fake_wt, 0o700)

        def fake_run_git(git_bin, cwd, *args, timeout=60.0, input_bytes=None):
            if args[:2] == ("worktree", "remove"):
                return 1, b"", b"remove failed"
            if args[:2] == ("worktree", "prune"):
                return 1, b"", b"prune failed"
            raise AssertionError(f"unexpected git args: {args}")

        with mock.patch.object(runner_mod, "_run_git", side_effect=fake_run_git):
            cleaned = runner_mod._cleanup_worktree(
                "/usr/bin/git", self.repo, self.wt_root, fake_wt
            )
        self.assertFalse(cleaned)
        self.assertFalse(fake_wt.exists())


if __name__ == "__main__":
    unittest.main()
