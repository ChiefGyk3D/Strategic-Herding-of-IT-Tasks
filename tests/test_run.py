import contextlib
import io
import json
import os
import sys
import unittest
from unittest.mock import patch

import _bootstrap  # noqa: F401

from shit import adapters, run
from shit.errors import ContractError


class FakeLauncher:
    def launch(self, argv, env, stdin, cwd, timeout, max_output):
        self.args = (argv, env, stdin, cwd, timeout, max_output)
        return run.Result(0, False, 0.0, False, b"", b"")


class RunTests(unittest.TestCase):
    def test_safe_plan_and_override(self):
        with patch("shit.run.backend.resolve") as resolve:
            resolve.return_value.tasks.get_task.return_value = {
                "title": "hello",
                "summary": "world",
            }
            plan = run.resolve_plan(object(), "task", "codex", [])
            self.assertEqual(
                plan.argv, ("codex", "exec", "--sandbox", "read-only", "-")
            )
            self.assertIn("hello", plan.stdin)
            plan = run.resolve_plan(
                object(), "task", "codex", ["--skip-git-repo-check"]
            )
            self.assertIn("--skip-git-repo-check", plan.overrides)
            with self.assertRaises(ContractError):
                run.resolve_plan(object(), "task", "codex", ["--full-auto"])

    def test_nasty_prompt_channels(self):
        for payload in ['space quote " - $(touch x)', "-leading", "line\nbreak"]:
            argv, stdin = adapters.get("copilot").command({}, payload, ())
            self.assertEqual(argv[-1], payload)
            self.assertEqual(stdin, "")
            for name in ("codex", "claude"):
                argv, stdin = adapters.get(name).command({}, payload, ())
                self.assertNotIn(payload, argv)
                self.assertEqual(stdin, payload)

    def test_dry_run_no_secret(self):
        fake = FakeLauncher()
        with (
            patch("shit.run.backend.resolve") as resolve,
            patch.dict(os.environ, {"SECRET_TEST": "secret-value"}),
        ):
            resolve.return_value.tasks.get_task.return_value = {
                "title": "hello",
                "summary": "world",
            }
            plan = run.resolve_plan(
                object(), "task", "codex", ["--skip-git-repo-check"]
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run.show_plan(plan, False)
            self.assertNotIn("secret-value", out.getvalue())
            self.assertIn("--skip-git-repo-check", out.getvalue())
            self.assertFalse(hasattr(fake, "args"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                run.show_plan(plan, True)
            data = json.loads(out.getvalue())
            self.assertEqual(data["argv"], list(plan.argv))
            self.assertIn("PATH", data["environment"])
            self.assertNotIn("secret-value", out.getvalue())

    def test_filter_timeout_and_cap(self):
        launcher = run.SubprocessLauncher()
        env = run.minimal_env(
            {"PATH": os.environ.get("PATH", ""), "SECRET_TEST": "hidden"}, ()
        )
        result = launcher.launch(
            [sys.executable, "-c", "import os; print(sorted(os.environ))"],
            env,
            None,
            ".",
            5,
            1024,
        )
        self.assertNotIn(b"SECRET_TEST", result.stdout)
        result = launcher.launch(
            [sys.executable, "-c", 'print("x" * 10000)'], env, None, ".", 5, 50
        )
        self.assertTrue(result.truncated)
        self.assertLessEqual(len(result.stdout) + len(result.stderr), 50)
        result = launcher.launch(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env,
            None,
            ".",
            1,
            100,
        )
        self.assertTrue(result.timed_out)

    def test_refusals(self):
        with self.assertRaises(ContractError):
            run.resolve_plan(object(), "task", "unknown", [])
        with patch("shit.run.backend.resolve") as resolve:
            resolve.return_value.tasks.get_task.side_effect = run.ShitError(9)
            with self.assertRaises(run.ShitError):
                run.resolve_plan(object(), "missing", "codex", [])
